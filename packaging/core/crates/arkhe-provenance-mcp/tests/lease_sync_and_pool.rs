//! Tests for:
//! 1. `PgPoolConfig` environment variable parsing and production defaults.
//! 2. `RetryPolicy::max_retry_window` and `MeterSyncWorker::effective_lease_duration` guardrails.
//! 3. Multi-worker PostgreSQL lease contention (`FOR UPDATE SKIP LOCKED`) and expired lease
//!    recovery after a simulated worker crash (run against a real PostgreSQL 16 instance).
//! 4. Connection-pool saturation test verifying slow Stripe API retries hold zero PostgreSQL
//!    connections and never cause `PgPool` acquire timeouts for concurrent HTTP handlers.

use arkhe_platform::{
    BillingLedger, LedgerMeterEvent, StripeBillingConfig, StripeUsagePayload, TenantBillingAccount,
};
use arkhe_provenance_mcp::billing_api::{
    self, CreateCheckoutParams, StripeApiClient, StripeApiError, StripeCheckoutSession,
    StripeCustomer, StripePortalSession,
};
use arkhe_provenance_mcp::meter_worker::{MeterSyncWorker, RetryPolicy};
use arkhe_provenance_mcp::{MetricsRegistry, PgPoolConfig};
use chrono::Utc;
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[test]
fn pg_pool_config_applies_safe_production_defaults_and_env_overrides() {
    let defaults = PgPoolConfig::from_lookup(|_| None);
    assert_eq!(defaults.max_connections, 5);
    assert_eq!(defaults.acquire_timeout, Duration::from_secs(5));
    assert_eq!(defaults.idle_timeout, Duration::from_secs(300));
    assert_eq!(defaults.max_lifetime, Duration::from_secs(1800));

    let mut env = HashMap::new();
    env.insert("ARKHE_DB_MAX_CONNECTIONS", "12");
    env.insert("ARKHE_DB_ACQUIRE_TIMEOUT_SECS", "3");
    env.insert("ARKHE_DB_IDLE_TIMEOUT_SECS", "120");
    env.insert("ARKHE_DB_MAX_LIFETIME_SECS", "900");
    let custom = PgPoolConfig::from_lookup(|k| env.get(k).map(|s| (*s).to_string()));
    assert_eq!(custom.max_connections, 12);
    assert_eq!(custom.acquire_timeout, Duration::from_secs(3));
    assert_eq!(custom.idle_timeout, Duration::from_secs(120));
    assert_eq!(custom.max_lifetime, Duration::from_secs(900));

    // Invalid or zero values fall back to safe defaults.
    let mut bad = HashMap::new();
    bad.insert("ARKHE_DB_MAX_CONNECTIONS", "0");
    bad.insert("ARKHE_DB_ACQUIRE_TIMEOUT_SECS", "not-a-number");
    let fallback = PgPoolConfig::from_lookup(|k| bad.get(k).map(|s| (*s).to_string()));
    assert_eq!(fallback, defaults);
}

#[test]
fn lease_duration_always_exceeds_retry_policy_max_window() {
    let default_policy = RetryPolicy::default();
    // 200ms + 400ms + 800ms = 1400ms
    assert_eq!(
        default_policy.max_retry_window(),
        Duration::from_millis(1400)
    );

    let stripe_cfg = StripeBillingConfig {
        stripe_account_id: "acct_test".into(),
        meter_event_name: "arkhe_verify_units".into(),
        webhook_secret: "whsec_test".into(),
        currency: "USD".into(),
        unit_price_minor: 100,
        webhook_tolerance_seconds: 300,
        payment_links: BTreeMap::new(),
        customer_portal_url: None,
    };
    let client = Arc::new(SlowTrackingStripeClient::new(Duration::from_millis(1), 0));
    let worker = MeterSyncWorker::new(
        None,
        Arc::new(BillingLedger::new()),
        stripe_cfg,
        client,
        Arc::new(MetricsRegistry::default()),
    )
    .with_retry_policy(RetryPolicy {
        max_attempts: 5,
        base_delay: Duration::from_secs(2),
        max_delay: Duration::from_secs(10),
    })
    // Deliberately pass a too-short lease; effective_lease_duration must clamp above retry window.
    .with_lease_duration(Duration::from_secs(1));

    let max_window = worker.retry_policy.max_retry_window();
    // 2 + 4 + 8 + 10 = 24s
    assert_eq!(max_window, Duration::from_secs(24));
    assert!(
        worker.effective_lease_duration() > max_window,
        "effective lease ({:?}) must exceed retry window ({:?})",
        worker.effective_lease_duration(),
        max_window
    );
}

struct SlowTrackingStripeClient {
    delay: Duration,
    transient_failures_per_key: u32,
    attempts_by_key: Mutex<HashMap<String, u32>>,
    in_flight_by_customer: Mutex<HashMap<String, usize>>,
    max_concurrent_by_customer: Mutex<HashMap<String, usize>>,
    total_calls: AtomicU32,
    active_calls: AtomicUsize,
}

impl SlowTrackingStripeClient {
    fn new(delay: Duration, transient_failures_per_key: u32) -> Self {
        Self {
            delay,
            transient_failures_per_key,
            attempts_by_key: Mutex::new(HashMap::new()),
            in_flight_by_customer: Mutex::new(HashMap::new()),
            max_concurrent_by_customer: Mutex::new(HashMap::new()),
            total_calls: AtomicU32::new(0),
            active_calls: AtomicUsize::new(0),
        }
    }

    fn max_concurrent_for(&self, customer_id: &str) -> usize {
        self.max_concurrent_by_customer
            .lock()
            .unwrap()
            .get(customer_id)
            .copied()
            .unwrap_or(0)
    }
}

impl StripeApiClient for SlowTrackingStripeClient {
    fn create_customer<'a>(
        &'a self,
        tenant_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<StripeCustomer>> + Send + 'a>> {
        let id = format!("cus_{tenant_id}");
        Box::pin(async move { Ok(StripeCustomer { id }) })
    }

    fn create_checkout_session<'a>(
        &'a self,
        params: CreateCheckoutParams,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<StripeCheckoutSession>> + Send + 'a>> {
        let id = format!("cs_{}", params.tenant_id);
        let url = format!("https://checkout.stripe.com/c/pay/{id}");
        Box::pin(async move { Ok(StripeCheckoutSession { id, url }) })
    }

    fn create_portal_session<'a>(
        &'a self,
        customer_id: &'a str,
        _return_url: &'a str,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<StripePortalSession>> + Send + 'a>> {
        let id = format!("bps_{customer_id}");
        let url = format!("https://billing.stripe.com/p/session/{id}");
        Box::pin(async move { Ok(StripePortalSession { id, url }) })
    }

    fn send_meter_event<'a>(
        &'a self,
        payload: &'a StripeUsagePayload,
    ) -> Pin<Box<dyn Future<Output = Result<String, StripeApiError>> + Send + 'a>> {
        let customer = payload.payload.stripe_customer_id.clone();
        let key = payload.identifier.clone();
        Box::pin(async move {
            self.total_calls.fetch_add(1, Ordering::SeqCst);
            self.active_calls.fetch_add(1, Ordering::SeqCst);
            {
                let mut map = self.in_flight_by_customer.lock().unwrap();
                let count = map.entry(customer.clone()).or_insert(0);
                *count += 1;
                let mut max_map = self.max_concurrent_by_customer.lock().unwrap();
                let entry = max_map.entry(customer.clone()).or_insert(0);
                if *count > *entry {
                    *entry = *count;
                }
            }

            tokio::time::sleep(self.delay).await;

            {
                let mut map = self.in_flight_by_customer.lock().unwrap();
                if let Some(count) = map.get_mut(&customer) {
                    *count = count.saturating_sub(1);
                }
            }
            self.active_calls.fetch_sub(1, Ordering::SeqCst);

            let attempt = {
                let mut attempts = self.attempts_by_key.lock().unwrap();
                let count = attempts.entry(key.clone()).or_insert(0);
                *count += 1;
                *count
            };
            if attempt <= self.transient_failures_per_key {
                return Err(StripeApiError::transient(
                    Some(429),
                    "simulated stripe rate limit",
                ));
            }
            Ok(format!("mtr_{key}"))
        })
    }
}

fn test_stripe_config() -> StripeBillingConfig {
    StripeBillingConfig {
        stripe_account_id: "acct_pg_lease_test".into(),
        meter_event_name: "arkhe_verify_units".into(),
        webhook_secret: "whsec_pg_lease_test".into(),
        currency: "USD".into(),
        unit_price_minor: 25,
        webhook_tolerance_seconds: 300,
        payment_links: BTreeMap::new(),
        customer_portal_url: None,
    }
}

async fn connect_test_pg() -> Option<sqlx::PgPool> {
    let url = std::env::var("ARKHE_TEST_BILLING_DATABASE_URL").ok()?;
    if url.trim().is_empty() {
        return None;
    }
    let cfg = PgPoolConfig {
        max_connections: 5,
        acquire_timeout: Duration::from_millis(500),
        idle_timeout: Duration::from_secs(60),
        max_lifetime: Duration::from_secs(300),
    };
    Some(
        cfg.build_options()
            .connect(url.trim())
            .await
            .expect("connect to ARKHE_TEST_BILLING_DATABASE_URL"),
    )
}

#[tokio::test]
#[ignore = "requires PostgreSQL with migrations 001..006 (set ARKHE_TEST_BILLING_DATABASE_URL)"]
async fn multi_worker_lease_prevents_concurrent_tenant_flush_and_recovers_expired_lease() {
    let pool = connect_test_pg()
        .await
        .expect("ARKHE_TEST_BILLING_DATABASE_URL must be set for ignored PG tests");
    let suffix = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let tenant_id = format!("tenant-lease-{suffix}");
    let customer_id = format!("cus_lease_{suffix}");

    billing_api::pg_upsert_billing_account(
        &pool,
        &TenantBillingAccount {
            tenant_id: tenant_id.clone(),
            stripe_customer_id: customer_id.clone(),
            stripe_subscription_id: Some(format!("sub_lease_{suffix}")),
            plan_tier: "pro".into(),
            status: "active".into(),
            updated_at: Utc::now(),
        },
    )
    .await
    .unwrap();

    for i in 0..3 {
        billing_api::pg_record_meter_event(
            &pool,
            &LedgerMeterEvent {
                tenant_id: tenant_id.clone(),
                seat: "seat-1".into(),
                idempotency_key: format!("lease-ev-{suffix}-{i}"),
                receipt_id: format!("{i:064x}"),
                overall: "PASS".into(),
                units: 1,
                recorded_at: Utc::now(),
                stripe_usage_record_id: None,
            },
        )
        .await
        .unwrap();
    }

    // Use max_concurrency=1 per worker so any concurrent overlap on the same customer_id
    // could ONLY come from two workers flushing the same tenant simultaneously.
    let stripe_client = Arc::new(SlowTrackingStripeClient::new(Duration::from_millis(80), 0));
    let worker_a = MeterSyncWorker::new(
        Some(pool.clone()),
        Arc::new(BillingLedger::new()),
        test_stripe_config(),
        stripe_client.clone(),
        Arc::new(MetricsRegistry::default()),
    )
    .with_worker_id(format!("worker-a-{suffix}"))
    .with_max_concurrency(1)
    .with_lease_duration(Duration::from_secs(10));

    let worker_b = MeterSyncWorker::new(
        Some(pool.clone()),
        Arc::new(BillingLedger::new()),
        test_stripe_config(),
        stripe_client.clone(),
        Arc::new(MetricsRegistry::default()),
    )
    .with_worker_id(format!("worker-b-{suffix}"))
    .with_max_concurrency(1)
    .with_lease_duration(Duration::from_secs(10));

    let (rep_a, rep_b) = tokio::join!(worker_a.flush_once(), worker_b.flush_once());
    assert_eq!(rep_a.flushed + rep_b.flushed, 3);
    assert!(
        (rep_a.flushed == 3 && rep_b.flushed == 0) || (rep_a.flushed == 0 && rep_b.flushed == 3),
        "exactly one worker must claim and flush tenant {tenant_id}; got a={rep_a:?}, b={rep_b:?}"
    );
    assert_eq!(
        stripe_client.max_concurrent_for(&customer_id),
        1,
        "two workers must never flush the same tenant concurrently"
    );

    // Part 2: Expired lease recovery after simulated worker crash.
    billing_api::pg_record_meter_event(
        &pool,
        &LedgerMeterEvent {
            tenant_id: tenant_id.clone(),
            seat: "seat-1".into(),
            idempotency_key: format!("lease-crash-{suffix}"),
            receipt_id: "ff".repeat(32),
            overall: "PASS".into(),
            units: 1,
            recorded_at: Utc::now(),
            stripe_usage_record_id: None,
        },
    )
    .await
    .unwrap();

    // Simulate a worker claiming the tenant with a 400ms lease and then crashing (never releasing).
    let claimed = billing_api::pg_claim_unsent_meter_tenants(
        &pool,
        &format!("crashed-worker-{suffix}"),
        Duration::from_millis(400),
        10,
    )
    .await
    .unwrap();
    assert!(claimed.iter().any(|(t, _)| t == &tenant_id));

    // While the lease is active, worker_b cannot claim or flush this tenant.
    let before_expiry = worker_b.flush_once().await;
    assert_eq!(before_expiry.flushed, 0);

    // After the lease expires, worker_b automatically recovers the tenant and flushes the event.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let after_expiry = worker_b.flush_once().await;
    assert_eq!(after_expiry.flushed, 1);
}

#[tokio::test]
#[ignore = "requires PostgreSQL with migrations 001..006 (set ARKHE_TEST_BILLING_DATABASE_URL)"]
async fn slow_stripe_retries_hold_zero_pg_connections_and_do_not_starve_http_handlers() {
    let pool = connect_test_pg()
        .await
        .expect("ARKHE_TEST_BILLING_DATABASE_URL must be set for ignored PG tests");
    let suffix = Utc::now().timestamp_nanos_opt().unwrap_or(0);

    // Seed 8 tenants (> 5 max_connections in PgPool!) each with an unsent meter event.
    let mut tenant_ids = Vec::new();
    for i in 0..8 {
        let tid = format!("tenant-sat-{suffix}-{i}");
        let cid = format!("cus_sat_{suffix}_{i}");
        billing_api::pg_upsert_billing_account(
            &pool,
            &TenantBillingAccount {
                tenant_id: tid.clone(),
                stripe_customer_id: cid,
                stripe_subscription_id: Some(format!("sub_sat_{suffix}_{i}")),
                plan_tier: "starter".into(),
                status: "active".into(),
                updated_at: Utc::now(),
            },
        )
        .await
        .unwrap();
        billing_api::pg_record_meter_event(
            &pool,
            &LedgerMeterEvent {
                tenant_id: tid.clone(),
                seat: "seat-1".into(),
                idempotency_key: format!("sat-ev-{suffix}-{i}"),
                receipt_id: format!("{:064x}", 1000 + i),
                overall: "PASS".into(),
                units: 1,
                recorded_at: Utc::now(),
                stripe_usage_record_id: None,
            },
        )
        .await
        .unwrap();
        tenant_ids.push(tid);
    }

    // Slow Stripe client: 250ms per request + 1 transient 429 retry per key (~600ms total wait).
    let stripe_client = Arc::new(SlowTrackingStripeClient::new(Duration::from_millis(250), 1));
    let worker = MeterSyncWorker::new(
        Some(pool.clone()),
        Arc::new(BillingLedger::new()),
        test_stripe_config(),
        stripe_client.clone(),
        Arc::new(MetricsRegistry::default()),
    )
    .with_worker_id(format!("sat-worker-{suffix}"))
    .with_retry_policy(RetryPolicy {
        max_attempts: 3,
        base_delay: Duration::from_millis(100),
        max_delay: Duration::from_millis(200),
    })
    .with_lease_duration(Duration::from_secs(30));

    let flush_task = tokio::spawn(async move { worker.flush_once().await });

    // Wait until Stripe calls are actively in flight, then hammer PgPool from concurrent HTTP handler tasks.
    let mut saw_in_flight = false;
    for _ in 0..40 {
        if stripe_client.active_calls.load(Ordering::SeqCst) >= 4 {
            saw_in_flight = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        saw_in_flight,
        "expected multiple slow Stripe calls in flight"
    );

    let mut handler_tasks = tokio::task::JoinSet::new();
    for i in 0..20 {
        let p = pool.clone();
        let tid = tenant_ids[i % tenant_ids.len()].clone();
        handler_tasks.spawn(async move {
            let acc = billing_api::pg_get_billing_account(&p, &tid).await?;
            assert!(acc.is_some());
            Ok::<(), anyhow::Error>(())
        });
    }
    while let Some(res) = handler_tasks.join_next().await {
        res.unwrap()
            .expect("concurrent HTTP handler DB query must not hit PgPool acquire timeout");
    }

    let report = flush_task.await.unwrap();
    assert_eq!(report.flushed, 8);
    assert_eq!(report.retries, 8);
    assert_eq!(report.failed, 0);
}

#[tokio::test]
#[ignore = "requires PostgreSQL with cloud-billing migrations 001..008 (set ARKHE_TEST_BILLING_DATABASE_URL)"]
async fn pg_api_key_cache_zero_rtt_warm_hits_async_flush_and_listen_notify_invalidation() {
    let url = std::env::var("ARKHE_TEST_BILLING_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .expect("ARKHE_TEST_BILLING_DATABASE_URL or DATABASE_URL must be set");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(8)
        .connect(url.trim())
        .await
        .expect("connect to PostgreSQL");

    let suffix = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let tenant_id = format!("tenant-keycache-{suffix}");

    let store_a = Arc::new(arkhe_provenance_mcp::ApiKeyStore::new());
    let store_b = Arc::new(arkhe_provenance_mcp::ApiKeyStore::new());

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let listener_handle =
        Arc::clone(&store_b).spawn_invalidation_listener(pool.clone(), shutdown_rx);
    tokio::time::sleep(Duration::from_millis(200)).await;

    let created = store_a
        .create(
            Some(&pool),
            &tenant_id,
            "seat-cache",
            &arkhe_provenance_mcp::api_keys::CreateApiKeyRequest {
                name: "warm-cache-key".into(),
                seat: Some("seat-cache".into()),
                scopes: Some(vec!["verify:read".into()]),
                environment: Some("test".into()),
                expires_in_days: Some(30),
                expires_at: None,
            },
        )
        .await
        .expect("create API key in PostgreSQL");

    let now = Utc::now();

    // 1. Cold lookup via arkhe_lookup_api_key_by_hash works WITHOUT x-arkhe-tenant hint.
    let cold_verified = store_a
        .verify_secret(Some(&pool), None, &created.secret, now)
        .await
        .expect("cold verify without tenant hint");
    assert_eq!(cold_verified.id, created.key.id);
    assert_eq!(cold_verified.tenant_id, tenant_id);
    assert_eq!(store_a.cached_entry_count(), 1);
    assert_eq!(store_a.pending_last_used_count(), 1);

    // 2. Async last_used_at contract: immediately after verify_secret, DB last_used_at MUST
    //    still be NULL (this assertion fails if a synchronous UPDATE is reintroduced).
    let listed_before_flush = store_a
        .list(Some(&pool), &tenant_id)
        .await
        .expect("list keys before flush");
    let before_row = listed_before_flush
        .iter()
        .find(|k| k.id == created.key.id)
        .expect("created key listed");
    assert!(
        before_row.last_used_at.is_none(),
        "verify_secret must NOT synchronously UPDATE last_used_at; found {:?}",
        before_row.last_used_at
    );

    // 3. Deterministic 0-RTT warm hit proof: close a separate PgPool and pass it to
    //    verify_secret; any PostgreSQL query would fail with PoolClosed, proving 0 RTTs.
    let closed_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(url.trim())
        .await
        .expect("connect disposable pool");
    closed_pool.close().await;
    for i in 0..25 {
        let warm = store_a
            .verify_secret(
                Some(&closed_pool),
                None,
                &created.secret,
                now + chrono::Duration::milliseconds(i),
            )
            .await
            .expect("warm hit must execute 0 PostgreSQL queries");
        assert_eq!(warm, cold_verified);
    }
    assert_eq!(
        store_a.pending_last_used_count(),
        1,
        "25 warm verifications for the same key must coalesce into 1 pending last_used_at update"
    );

    // 4. Async batch flush persists last_used_at under FORCE RLS.
    let flushed = store_a
        .flush_last_used_once(&pool)
        .await
        .expect("flush_last_used_once");
    assert_eq!(flushed, 1);
    assert_eq!(store_a.pending_last_used_count(), 0);

    let listed_after_flush = store_a
        .list(Some(&pool), &tenant_id)
        .await
        .expect("list keys after flush");
    let after_row = listed_after_flush
        .iter()
        .find(|k| k.id == created.key.id)
        .expect("created key listed after flush");
    assert!(
        after_row.last_used_at.is_some(),
        "last_used_at must be persisted after async batch flush"
    );

    // 5. Multi-instance LISTEN/NOTIFY propagation on revoke:
    //    Warm key on store_b, revoke on store_a, verify store_b evicts & rejects immediately.
    let warm_b = store_b
        .verify_secret(Some(&pool), None, &created.secret, Utc::now())
        .await
        .expect("warm key on store_b");
    assert_eq!(warm_b.id, created.key.id);
    assert_eq!(store_b.cached_entry_count(), 1);

    store_a
        .revoke(Some(&pool), &tenant_id, &created.key.id)
        .await
        .expect("revoke on store_a");
    assert_eq!(store_a.cached_entry_count(), 0);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while store_b.cached_entry_count() > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        store_b.cached_entry_count(),
        0,
        "store_b listener must evict revoked key upon NOTIFY"
    );
    assert_eq!(
        store_b
            .verify_secret(Some(&pool), None, &created.secret, Utc::now())
            .await,
        Err(arkhe_provenance_mcp::api_keys::VerifyKeyError::Revoked)
    );

    // 6. Multi-instance LISTEN/NOTIFY propagation on rotate + disconnect clear simulation.
    let created2 = store_a
        .create(
            Some(&pool),
            &tenant_id,
            "seat-cache",
            &arkhe_provenance_mcp::api_keys::CreateApiKeyRequest {
                name: "rotate-notify-key".into(),
                seat: Some("seat-cache".into()),
                scopes: Some(vec!["verify:read".into()]),
                environment: Some("test".into()),
                expires_in_days: Some(30),
                expires_at: None,
            },
        )
        .await
        .expect("create second API key");

    store_b
        .verify_secret(Some(&pool), None, &created2.secret, Utc::now())
        .await
        .expect("warm second key on store_b");
    assert_eq!(store_b.cached_entry_count(), 1);

    let rotated = store_a
        .rotate(Some(&pool), &tenant_id, &created2.key.id, Some(60))
        .await
        .expect("rotate on store_a");
    let deadline2 = tokio::time::Instant::now() + Duration::from_secs(3);
    while store_b.cached_entry_count() > 0 && tokio::time::Instant::now() < deadline2 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        store_b.cached_entry_count(),
        0,
        "store_b listener must evict rotated key upon NOTIFY"
    );
    assert_eq!(
        store_b
            .verify_secret(
                Some(&pool),
                None,
                &created2.secret,
                rotated.grace_expires_at + chrono::Duration::seconds(1),
            )
            .await,
        Err(arkhe_provenance_mcp::api_keys::VerifyKeyError::Expired)
    );

    // Listener disconnect simulation clears cached entries immediately.
    store_b
        .verify_secret(Some(&pool), None, &rotated.secret, Utc::now())
        .await
        .expect("warm replacement key on store_b");
    assert_eq!(store_b.cached_entry_count(), 1);
    store_b.on_listener_disconnect();
    assert_eq!(store_b.cached_entry_count(), 0);

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), listener_handle).await;
}

#[tokio::test]
#[ignore = "requires PostgreSQL with cloud-billing migrations 001..008 (set ARKHE_TEST_BILLING_DATABASE_URL)"]
async fn pg_api_key_verify_benchmark_warm_cache_vs_cold_lookup() {
    let url = std::env::var("ARKHE_TEST_BILLING_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .expect("ARKHE_TEST_BILLING_DATABASE_URL or DATABASE_URL must be set");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(url.trim())
        .await
        .expect("connect to PostgreSQL");

    let suffix = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let tenant_id = format!("tenant-keybench-{suffix}");
    let store = arkhe_provenance_mcp::ApiKeyStore::new();
    let created = store
        .create(
            Some(&pool),
            &tenant_id,
            "seat-bench",
            &arkhe_provenance_mcp::api_keys::CreateApiKeyRequest {
                name: "bench-key".into(),
                seat: Some("seat-bench".into()),
                scopes: Some(vec!["verify:read".into()]),
                environment: Some("test".into()),
                expires_in_days: Some(30),
                expires_at: None,
            },
        )
        .await
        .expect("create benchmark key");

    let now = Utc::now();
    // Cold 1-RTT PostgreSQL lookups (cache cleared before each call).
    let cold_iters = 50usize;
    let cold_start = std::time::Instant::now();
    for _ in 0..cold_iters {
        store.clear_cache();
        store
            .verify_secret(Some(&pool), None, &created.secret, now)
            .await
            .expect("cold verify");
    }
    let cold_elapsed = cold_start.elapsed();
    let cold_ops_per_sec = cold_iters as f64 / cold_elapsed.as_secs_f64();

    // Warm 0-RTT in-memory cache hits.
    let warm_iters = 5_000usize;
    let warm_start = std::time::Instant::now();
    for _ in 0..warm_iters {
        store
            .verify_secret(Some(&pool), None, &created.secret, now)
            .await
            .expect("warm verify");
    }
    let warm_elapsed = warm_start.elapsed();
    let warm_ops_per_sec = warm_iters as f64 / warm_elapsed.as_secs_f64();
    let speedup = warm_ops_per_sec / cold_ops_per_sec.max(1.0);

    eprintln!(
        "API key verify benchmark: cold_1rtt={cold_ops_per_sec:.0} ops/s ({cold_iters} in {cold_elapsed:?}), \
         warm_cache={warm_ops_per_sec:.0} ops/s ({warm_iters} in {warm_elapsed:?}), speedup={speedup:.1}x"
    );
    assert!(
        speedup >= 10.0,
        "expected warm cached verify throughput >= 10x faster than cold PG lookup, got {speedup:.1}x"
    );
}
