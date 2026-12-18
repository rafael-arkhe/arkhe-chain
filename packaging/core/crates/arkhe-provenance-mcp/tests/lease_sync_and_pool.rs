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

struct RecordingAlertNotifier {
    notifications: Mutex<Vec<arkhe_provenance_mcp::meter_worker::QuotaAlertNotification>>,
}

impl RecordingAlertNotifier {
    fn new() -> Self {
        Self {
            notifications: Mutex::new(Vec::new()),
        }
    }

    fn count(&self) -> usize {
        self.notifications.lock().unwrap().len()
    }
}

impl arkhe_provenance_mcp::meter_worker::AlertNotifier for RecordingAlertNotifier {
    fn notify(&self, notification: &arkhe_provenance_mcp::meter_worker::QuotaAlertNotification) {
        self.notifications
            .lock()
            .unwrap()
            .push(notification.clone());
    }
}

async fn seed_quota_alert_rules_rls(
    pool: &sqlx::PgPool,
    tenant_id: &str,
    rules: &[billing_api::QuotaAlertRow],
) {
    let mut tx = pool.begin().await.expect("begin alert seed tx");
    sqlx::query(billing_api::SQL_SET_LOCAL_TENANT)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await
        .expect("set local tenant for alert seed");
    for r in rules {
        sqlx::query(
            "INSERT INTO billing_quota_alerts (
                 tenant_id, threshold_percent, enabled, channel, destination, updated_at
             ) VALUES ($1, $2, $3, $4, $5, clock_timestamp())
             ON CONFLICT (tenant_id, threshold_percent) DO UPDATE SET
                 enabled = EXCLUDED.enabled,
                 channel = EXCLUDED.channel,
                 destination = EXCLUDED.destination,
                 updated_at = clock_timestamp()",
        )
        .bind(tenant_id)
        .bind(i16::from(r.threshold_percent))
        .bind(r.enabled)
        .bind(&r.channel)
        .bind(&r.destination)
        .execute(&mut *tx)
        .await
        .expect("upsert billing_quota_alerts");
    }
    tx.commit().await.expect("commit alert seed tx");
}

static QUOTA_ALERT_DB_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn disable_quota_alert_rules_rls(pool: &sqlx::PgPool, tenant_ids: &[String]) {
    for tenant_id in tenant_ids {
        let mut tx = pool.begin().await.expect("begin alert cleanup tx");
        sqlx::query(billing_api::SQL_SET_LOCAL_TENANT)
            .bind(tenant_id)
            .execute(&mut *tx)
            .await
            .expect("set local tenant for alert cleanup");
        sqlx::query(
            "UPDATE billing_quota_alerts
             SET enabled = false, updated_at = clock_timestamp()
             WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .execute(&mut *tx)
        .await
        .expect("disable billing_quota_alerts");
        sqlx::query(
            "UPDATE billing_quota_alert_deliveries
             SET status = 'delivered',
                 delivered_at = COALESCE(delivered_at, clock_timestamp()),
                 claimed_by = '',
                 claim_expires_at = to_timestamp(0)
             WHERE tenant_id = $1 AND status = 'pending'",
        )
        .bind(tenant_id)
        .execute(&mut *tx)
        .await
        .expect("clear pending billing_quota_alert_deliveries");
        tx.commit().await.expect("commit alert cleanup tx");
    }
}

#[tokio::test]
#[ignore = "requires PostgreSQL with migrations 001..008 (set ARKHE_TEST_BILLING_DATABASE_URL)"]
async fn quota_alert_evaluator_uses_single_read_tx_per_tenant() {
    let _guard = QUOTA_ALERT_DB_LOCK.lock().await;
    let url = std::env::var("ARKHE_TEST_BILLING_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .expect("ARKHE_TEST_BILLING_DATABASE_URL or DATABASE_URL must be set");
    let seed_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(url.trim())
        .await
        .expect("connect seed pool");
    let observer_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(url.trim())
        .await
        .expect("connect observer pool");

    let n: usize = 20;
    let suffix = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let now = Utc::now();
    let ledger = Arc::new(BillingLedger::new());
    let alerts = Arc::new(arkhe_provenance_mcp::QuotaAlertStore::new());

    // Plan with included_units = 2 so 1 unit = 50% (below 80%/90%) and 2 units = 100% (crosses both).
    let mut plans =
        arkhe_platform::commercial_plans("USD", String::new(), String::new(), String::new());
    for plan in &mut plans {
        if plan.plan_tier == "starter" {
            plan.included_units = 2;
        }
    }

    let mut tenant_ids = Vec::with_capacity(n);
    for i in 0..n {
        let tid = format!("tenant-txconsol-{suffix}-{i:02}");
        let acc = TenantBillingAccount {
            tenant_id: tid.clone(),
            stripe_customer_id: format!("cus_txconsol_{suffix}_{i:02}"),
            stripe_subscription_id: Some(format!("sub_txconsol_{suffix}_{i:02}")),
            plan_tier: "starter".into(),
            status: "active".into(),
            updated_at: now,
        };
        billing_api::pg_upsert_billing_account(&seed_pool, &acc)
            .await
            .expect("upsert billing account");
        ledger.upsert_account(acc).unwrap();

        let rules = vec![
            billing_api::QuotaAlertRow {
                tenant_id: tid.clone(),
                threshold_percent: 80,
                enabled: true,
                channel: "email".into(),
                destination: format!("ops-{i}@example.com"),
                last_triggered_cycle: None,
                last_triggered_at: None,
            },
            billing_api::QuotaAlertRow {
                tenant_id: tid.clone(),
                threshold_percent: 90,
                enabled: true,
                channel: "webhook".into(),
                destination: format!("https://hooks.example.com/{i}"),
                last_triggered_cycle: None,
                last_triggered_at: None,
            },
        ];
        seed_quota_alert_rules_rls(&seed_pool, &tid, &rules).await;
        alerts.set_rules(
            &tid,
            rules
                .into_iter()
                .map(|r| arkhe_provenance_mcp::meter_worker::QuotaAlertRule {
                    threshold_percent: r.threshold_percent,
                    enabled: r.enabled,
                    channel: r.channel,
                    destination: r.destination,
                    last_triggered_cycle: None,
                    last_triggered_at: None,
                })
                .collect(),
        );

        // Seed 1 unit = 50% usage (below 80% and 90% thresholds -> pure read pass).
        let ev1_key = format!("txconsol-ev1-{suffix}-{i}");
        billing_api::pg_record_meter_event(
            &seed_pool,
            &LedgerMeterEvent {
                tenant_id: tid.clone(),
                seat: "seat-1".into(),
                idempotency_key: ev1_key.clone(),
                receipt_id: format!("{:064x}", 10_000 + i),
                overall: "PASS".into(),
                units: 1,
                recorded_at: now,
                stripe_usage_record_id: None,
            },
        )
        .await
        .expect("record initial meter event");
        billing_api::pg_mark_meter_events_synced_batch(
            &seed_pool,
            &tid,
            &[(ev1_key, format!("mtr_txconsol_1_{suffix}_{i}"))],
        )
        .await
        .expect("mark initial meter event synced");
        tenant_ids.push(tid);
    }

    // Flush seed_pool backend stats by closing before measuring.
    seed_pool.close().await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Pass 1: Read-only evaluation (0 thresholds crossed).
    // Consolidated helper must open at most N read transactions (instead of 3 * N).
    let read_pool = PgPoolConfig::from_lookup(|_| None)
        .build_options()
        .min_connections(2)
        .connect(url.trim())
        .await
        .expect("connect read pool");
    let notifier = Arc::new(RecordingAlertNotifier::new());
    let metrics = Arc::new(MetricsRegistry::default());
    let evaluator = arkhe_provenance_mcp::QuotaAlertEvaluator::new(
        Some(read_pool.clone()),
        ledger.clone(),
        plans.clone(),
        alerts.clone(),
        notifier.clone(),
        metrics.clone(),
    );

    let xact_before: i64 = sqlx::query_scalar(
        "SELECT xact_commit FROM pg_stat_database WHERE datname = current_database()",
    )
    .fetch_one(&observer_pool)
    .await
    .expect("read xact_commit before read pass");

    let read_report = evaluator.evaluate_at(now).await;
    read_pool.close().await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    let xact_after: i64 = sqlx::query_scalar(
        "SELECT xact_commit FROM pg_stat_database WHERE datname = current_database()",
    )
    .fetch_one(&observer_pool)
    .await
    .expect("read xact_commit after read pass");

    let read_xacts = (xact_after - xact_before - 1).max(0);
    assert_eq!(read_report.tenants_checked, n as u64);
    assert_eq!(read_report.alerts_triggered, 0);
    assert!(
        read_xacts <= (n as i64) + 5,
        "expected at most ~{n} read transactions (1 per tenant), got {read_xacts} (3*N would be {})",
        3 * n
    );

    // Seed a second unit per tenant so usage = 2/2 = 100% (crosses both 80% and 90%).
    let seed_pool_2 = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(url.trim())
        .await
        .expect("connect seed pool 2");
    for (i, tid) in tenant_ids.iter().enumerate() {
        let ev2_key = format!("txconsol-ev2-{suffix}-{i}");
        billing_api::pg_record_meter_event(
            &seed_pool_2,
            &LedgerMeterEvent {
                tenant_id: tid.clone(),
                seat: "seat-1".into(),
                idempotency_key: ev2_key.clone(),
                receipt_id: format!("{:064x}", 20_000 + i),
                overall: "PASS".into(),
                units: 1,
                recorded_at: now,
                stripe_usage_record_id: None,
            },
        )
        .await
        .expect("record threshold-crossing meter event");
        billing_api::pg_mark_meter_events_synced_batch(
            &seed_pool_2,
            tid,
            &[(ev2_key, format!("mtr_txconsol_2_{suffix}_{i}"))],
        )
        .await
        .expect("mark second meter event synced");
    }
    seed_pool_2.close().await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Pass 2: Both thresholds crossed per tenant -> 1 read tx + 1 batched write tx per tenant (<= 2 * N),
    // instead of 3 * N reads + 2 * N writes = 5 * N.
    let write_pool = PgPoolConfig::from_lookup(|_| None)
        .build_options()
        .min_connections(2)
        .connect(url.trim())
        .await
        .expect("connect write pool");
    let evaluator_2 = arkhe_provenance_mcp::QuotaAlertEvaluator::new(
        Some(write_pool.clone()),
        ledger.clone(),
        plans.clone(),
        alerts.clone(),
        notifier.clone(),
        metrics.clone(),
    );

    let xact_before_2: i64 = sqlx::query_scalar(
        "SELECT xact_commit FROM pg_stat_database WHERE datname = current_database()",
    )
    .fetch_one(&observer_pool)
    .await
    .expect("read xact_commit before trigger pass");

    let trigger_report = evaluator_2.evaluate_at(now).await;
    write_pool.close().await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    let xact_after_2: i64 = sqlx::query_scalar(
        "SELECT xact_commit FROM pg_stat_database WHERE datname = current_database()",
    )
    .fetch_one(&observer_pool)
    .await
    .expect("read xact_commit after trigger pass");

    let trigger_xacts = (xact_after_2 - xact_before_2 - 1).max(0);
    assert_eq!(trigger_report.tenants_checked, n as u64);
    assert_eq!(trigger_report.alerts_triggered, (2 * n) as u64);
    assert_eq!(trigger_report.alerts_skipped_idempotent, 0);
    assert_eq!(notifier.count(), 2 * n);
    assert_eq!(
        metrics.quota_alerts_triggered.load(Ordering::Relaxed),
        (2 * n) as u64
    );
    assert!(
        trigger_xacts <= (2 * n as i64) + 6,
        "expected at most ~{} transactions (1 read + 1 batched write per tenant), got {trigger_xacts} (5*N would be {})",
        2 * n,
        5 * n
    );

    // Pass 3: Idempotent re-evaluation triggers 0 new notifications and skips all 2 * N.
    let idem_pool = PgPoolConfig::from_lookup(|_| None)
        .build_options()
        .connect(url.trim())
        .await
        .expect("connect idempotency pool");
    let evaluator_3 = arkhe_provenance_mcp::QuotaAlertEvaluator::new(
        Some(idem_pool.clone()),
        ledger,
        plans,
        alerts,
        notifier.clone(),
        metrics,
    );
    let idem_report = evaluator_3.evaluate_at(now).await;
    assert_eq!(idem_report.tenants_checked, n as u64);
    assert_eq!(idem_report.alerts_triggered, 0);
    assert_eq!(idem_report.alerts_skipped_idempotent, (2 * n) as u64);
    assert_eq!(notifier.count(), 2 * n);

    disable_quota_alert_rules_rls(&idem_pool, &tenant_ids).await;
}

#[tokio::test]
#[ignore = "requires PostgreSQL with migrations 001..008 (set ARKHE_TEST_BILLING_DATABASE_URL)"]
async fn billing_loops_bound_db_concurrency_without_pool_starvation() {
    let _guard = QUOTA_ALERT_DB_LOCK.lock().await;
    let url = std::env::var("ARKHE_TEST_BILLING_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .expect("ARKHE_TEST_BILLING_DATABASE_URL or DATABASE_URL must be set");

    // Default 5-connection pool with tight 500ms acquire_timeout to surface any starvation immediately.
    let cfg = PgPoolConfig {
        max_connections: 5,
        acquire_timeout: Duration::from_millis(500),
        idle_timeout: Duration::from_secs(60),
        max_lifetime: Duration::from_secs(300),
    };
    let pool = cfg
        .build_options()
        .min_connections(5)
        .connect(url.trim())
        .await
        .expect("connect 5-connection pool");

    let n: usize = 80;
    let suffix = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let now = Utc::now();
    let ledger = Arc::new(BillingLedger::new());
    let alerts = Arc::new(arkhe_provenance_mcp::QuotaAlertStore::new());
    let mut tenant_ids = Vec::with_capacity(n);

    for i in 0..n {
        let tid = format!("tenant-conc-{suffix}-{i:03}");
        let acc = TenantBillingAccount {
            tenant_id: tid.clone(),
            stripe_customer_id: format!("cus_conc_{suffix}_{i:03}"),
            stripe_subscription_id: Some(format!("sub_conc_{suffix}_{i:03}")),
            plan_tier: "pro".into(),
            status: "active".into(),
            updated_at: now,
        };
        billing_api::pg_upsert_billing_account(&pool, &acc)
            .await
            .expect("upsert billing account");
        ledger.upsert_account(acc).unwrap();

        let rules = vec![billing_api::QuotaAlertRow {
            tenant_id: tid.clone(),
            threshold_percent: 80,
            enabled: true,
            channel: "email".into(),
            destination: format!("conc-{i}@example.com"),
            last_triggered_cycle: None,
            last_triggered_at: None,
        }];
        seed_quota_alert_rules_rls(&pool, &tid, &rules).await;
        alerts.set_rules(
            &tid,
            vec![arkhe_provenance_mcp::meter_worker::QuotaAlertRule {
                threshold_percent: 80,
                enabled: true,
                channel: "email".into(),
                destination: format!("conc-{i}@example.com"),
                last_triggered_cycle: None,
                last_triggered_at: None,
            }],
        );
        let ev_key = format!("conc-ev-{suffix}-{i}");
        billing_api::pg_record_meter_event(
            &pool,
            &LedgerMeterEvent {
                tenant_id: tid.clone(),
                seat: "seat-1".into(),
                idempotency_key: ev_key.clone(),
                receipt_id: format!("{:064x}", 30_000 + i),
                overall: "PASS".into(),
                units: 1,
                recorded_at: now,
                stripe_usage_record_id: None,
            },
        )
        .await
        .expect("record meter event");
        billing_api::pg_mark_meter_events_synced_batch(
            &pool,
            &tid,
            &[(ev_key, format!("mtr_conc_{suffix}_{i}"))],
        )
        .await
        .expect("mark meter event synced");
        tenant_ids.push(tid);
    }

    // 1. Measure sequential baseline (1 tenant at a time) vs concurrent bounded JoinSet hydration.
    let seq_cache = arkhe_platform::EntitlementCache::new();
    let seq_start = std::time::Instant::now();
    for tid in &tenant_ids {
        let count = arkhe_provenance_mcp::cloud::hydrate_entitlement_cache_from_db(
            &pool,
            &seq_cache,
            std::slice::from_ref(tid),
        )
        .await;
        assert_eq!(count, 1);
    }
    let seq_elapsed = seq_start.elapsed();

    let conc_cache = arkhe_platform::EntitlementCache::new();
    let conc_start = std::time::Instant::now();
    let hydrated = arkhe_provenance_mcp::cloud::hydrate_entitlement_cache_from_db(
        &pool,
        &conc_cache,
        &tenant_ids,
    )
    .await;
    let conc_elapsed = conc_start.elapsed();
    assert_eq!(hydrated, n);
    assert!(
        conc_elapsed < seq_elapsed.mul_f64(0.85),
        "expected bounded concurrent hydration ({conc_elapsed:?}) to beat sequential execution ({seq_elapsed:?}) with MAX_CONCURRENT_DB_OPS={}",
        arkhe_provenance_mcp::meter_worker::MAX_CONCURRENT_DB_OPS
    );

    // 2. Run hydrate_entitlement_cache_from_db + QuotaAlertEvaluator::evaluate_at concurrently
    //    with 40 simulated HTTP handler queries on the SAME 5-connection PgPool.
    let evaluator = arkhe_provenance_mcp::QuotaAlertEvaluator::new(
        Some(pool.clone()),
        ledger,
        arkhe_platform::commercial_plans("USD", String::new(), String::new(), String::new()),
        alerts,
        Arc::new(arkhe_provenance_mcp::LoggingAlertNotifier),
        Arc::new(MetricsRegistry::default()),
    );

    let hydrate_pool = pool.clone();
    let hydrate_tenants = tenant_ids.clone();
    let hydrate_task = tokio::spawn(async move {
        let cache = arkhe_platform::EntitlementCache::new();
        arkhe_provenance_mcp::cloud::hydrate_entitlement_cache_from_db(
            &hydrate_pool,
            &cache,
            &hydrate_tenants,
        )
        .await
    });

    let eval_task = tokio::spawn(async move { evaluator.evaluate_at(now).await });

    let mut http_tasks = tokio::task::JoinSet::new();
    for i in 0..40 {
        let p = pool.clone();
        let tid = tenant_ids[i % tenant_ids.len()].clone();
        http_tasks.spawn(async move {
            let acc = billing_api::pg_get_billing_account(&p, &tid).await?;
            assert!(acc.is_some());
            Ok::<(), anyhow::Error>(())
        });
    }

    while let Some(res) = http_tasks.join_next().await {
        res.unwrap().expect(
            "concurrent HTTP query must not hit PgPool acquire timeout during billing loops",
        );
    }

    let hydrated_concurrent = hydrate_task.await.unwrap();
    let eval_report = eval_task.await.unwrap();
    assert_eq!(hydrated_concurrent, n);
    assert_eq!(eval_report.tenants_checked, n as u64);

    disable_quota_alert_rules_rls(&pool, &tenant_ids).await;
}

struct RevocationTestFixture {
    oidc: arkhe_platform::OidcConfig,
    idp_seed: [u8; 32],
    caller_auth: arkhe_platform::CallerAuthKey,
    caller_seed: [u8; 32],
}

impl RevocationTestFixture {
    fn new(seed_byte: u8) -> Self {
        let idp_seed = [seed_byte; 32];
        let idp_pub = ed25519_dalek::SigningKey::from_bytes(&idp_seed)
            .verifying_key()
            .to_bytes();
        let caller_seed = [seed_byte.wrapping_add(1); 32];
        let caller_pub = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&caller_seed)
                .verifying_key()
                .to_bytes(),
        );
        let oidc = arkhe_platform::OidcConfig {
            schema: arkhe_platform::OIDC_CONFIG_SCHEMA.into(),
            issuer: "https://idp.arkhe.test".into(),
            audience: "arkhe-provenance-mcp".into(),
            clock_skew_seconds: 30,
            jwks: vec![arkhe_platform::JwkEd25519 {
                kid: "idp-rev-1".into(),
                public_key_hex: hex::encode(idp_pub),
                active: true,
            }],
        };
        let caller_auth = arkhe_platform::CallerAuthKey {
            schema: arkhe_platform::CALLER_AUTH_KEY_SCHEMA.into(),
            public_key_hex: caller_pub,
        };
        Self {
            oidc,
            idp_seed,
            caller_auth,
            caller_seed,
        }
    }

    fn sign_jwt(&self, tenant: &str, jti: &str, roles: Vec<String>, now: i64) -> String {
        let claims = arkhe_platform::OidcClaims {
            iss: self.oidc.issuer.clone(),
            aud: self.oidc.audience.clone(),
            sub: format!("svc-{tenant}"),
            jti: jti.into(),
            iat: now - 10,
            nbf: Some(now - 10),
            exp: now + 600,
            tenant: tenant.into(),
            seat: tenant.into(),
            roles,
        };
        format!(
            "Bearer {}",
            arkhe_platform::sign_oidc_jwt("idp-rev-1", &claims, self.idp_seed).unwrap()
        )
    }

    fn sign_caller_token(&self, tenant: &str, nonce: &str, now: i64) -> String {
        let token = arkhe_platform::sign_caller_token_with_scopes(
            tenant,
            &format!("svc-{tenant}"),
            now - 10,
            now + 600,
            nonce,
            &["verify:read".to_string()],
            self.caller_seed,
        )
        .unwrap();
        format!(
            "Bearer {}",
            arkhe_platform::encode_caller_token_bearer(&token).unwrap()
        )
    }

    async fn spawn_instance(
        &self,
        pool: Option<sqlx::PgPool>,
        revocations: Arc<arkhe_platform::RevocationList>,
        api_keys: Arc<arkhe_provenance_mcp::ApiKeyStore>,
    ) -> std::net::SocketAddr {
        let state = arkhe_provenance_mcp::AppState {
            pool,
            caller_auth: Some(self.caller_auth.clone()),
            cloud: arkhe_provenance_mcp::CloudState {
                oidc: Some(self.oidc.clone()),
                revocations: Some(revocations),
                api_keys,
                ..arkhe_provenance_mcp::CloudState::default()
            },
            ..arkhe_provenance_mcp::AppState::default()
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral HTTP port");
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, arkhe_provenance_mcp::router_with(state)).await;
        });
        addr
    }
}

#[tokio::test]
#[ignore = "requires PostgreSQL with cloud-billing migrations 001..010 (set ARKHE_TEST_BILLING_DATABASE_URL)"]
async fn revoked_token_persists_across_restart_and_syncs_across_replicas() {
    let url = std::env::var("ARKHE_TEST_BILLING_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .expect("ARKHE_TEST_BILLING_DATABASE_URL or DATABASE_URL must be set");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(6)
        .connect(url.trim())
        .await
        .expect("connect to PostgreSQL");

    let suffix = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let tenant_id = format!("tenant-revsync-{suffix}");
    let fixture = RevocationTestFixture::new(0x41);
    let now = Utc::now().timestamp();

    let api_keys = Arc::new(arkhe_provenance_mcp::ApiKeyStore::new());
    let km_key = api_keys
        .create(
            Some(&pool),
            &tenant_id,
            &tenant_id,
            &arkhe_provenance_mcp::api_keys::CreateApiKeyRequest {
                name: "rev-sync-keys-manage".into(),
                seat: Some(tenant_id.clone()),
                scopes: Some(vec!["keys:manage".into(), "verify:read".into()]),
                environment: Some("test".into()),
                expires_in_days: Some(30),
                expires_at: None,
            },
        )
        .await
        .expect("create keys:manage API key");
    let km_bearer = format!("Bearer {}", km_key.secret);

    let jti = format!("jti-sync-{suffix}");
    let nonce = format!("nonce-sync-{suffix}");
    let jwt_bearer = fixture.sign_jwt(&tenant_id, &jti, vec!["verifier".into()], now);
    let ct_bearer = fixture.sign_caller_token(&tenant_id, &nonce, now);

    // Instance A (receives POST /v1/auth/revoke) and Instance B (listens via LISTEN/NOTIFY).
    let rev_a = Arc::new(arkhe_platform::RevocationList::new());
    let rev_b = Arc::new(arkhe_platform::RevocationList::new());
    arkhe_provenance_mcp::hydrate_revocations_from_db(&pool, &rev_a)
        .await
        .expect("hydrate instance A");
    arkhe_provenance_mcp::hydrate_revocations_from_db(&pool, &rev_b)
        .await
        .expect("hydrate instance B");

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let listener_b = arkhe_provenance_mcp::spawn_revocation_listener(
        pool.clone(),
        Arc::clone(&rev_b),
        shutdown_rx,
    );
    // Give PgListener a brief moment to complete LISTEN before revoking on A.
    tokio::time::sleep(Duration::from_millis(200)).await;

    let addr_a = fixture
        .spawn_instance(
            Some(pool.clone()),
            Arc::clone(&rev_a),
            Arc::clone(&api_keys),
        )
        .await;
    // Instance B has pool=None on AppState to prove hot-path auth uses zero DB round-trips.
    let addr_b = fixture
        .spawn_instance(None, Arc::clone(&rev_b), Arc::clone(&api_keys))
        .await;

    let client = reqwest::Client::new();

    // Before revocation, both JWT and CallerToken pass authentication on instance B (non-401).
    for bearer in [&jwt_bearer, &ct_bearer] {
        let resp = client
            .post(format!("http://{addr_b}/v1/verify"))
            .header("Authorization", bearer)
            .json(&serde_json::json!({}))
            .send()
            .await
            .expect("verify before revoke");
        assert_ne!(
            resp.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "token must not be rejected before revocation"
        );
    }

    // Revoke both OIDC JWT jti and CallerToken nonce on instance A.
    for token_id in [&jti, &nonce] {
        let resp = client
            .post(format!("http://{addr_a}/v1/auth/revoke"))
            .header("Authorization", &km_bearer)
            .json(&serde_json::json!({
                "token_id": token_id,
                "expires_at": now + 600,
            }))
            .send()
            .await
            .expect("POST /v1/auth/revoke");
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
    }

    // Instance B must reject both tokens with 401 TOKEN_REVOKED within 1 second via NOTIFY.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    while (!rev_b.is_revoked_for_tenant(&tenant_id, &jti, now)
        || !rev_b.is_revoked_for_tenant(&tenant_id, &nonce, now))
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    for bearer in [&jwt_bearer, &ct_bearer] {
        let resp = client
            .post(format!("http://{addr_b}/v1/verify"))
            .header("Authorization", bearer)
            .json(&serde_json::json!({}))
            .send()
            .await
            .expect("verify on instance B after NOTIFY");
        assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
        let body = resp.text().await.unwrap();
        assert!(
            body.contains("TOKEN_REVOKED"),
            "expected TOKEN_REVOKED, got: {body}"
        );
    }

    // Fresh restarted Instance C hydrated from PostgreSQL must reject both tokens immediately.
    let rev_c = Arc::new(arkhe_platform::RevocationList::new());
    let hydrated_c = arkhe_provenance_mcp::hydrate_revocations_from_db(&pool, &rev_c)
        .await
        .expect("hydrate fresh instance C");
    assert!(hydrated_c >= 2);
    let addr_c = fixture
        .spawn_instance(None, Arc::clone(&rev_c), Arc::clone(&api_keys))
        .await;
    for bearer in [&jwt_bearer, &ct_bearer] {
        let resp = client
            .post(format!("http://{addr_c}/v1/verify"))
            .header("Authorization", bearer)
            .json(&serde_json::json!({}))
            .send()
            .await
            .expect("verify on restarted instance C");
        assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
        let body = resp.text().await.unwrap();
        assert!(
            body.contains("TOKEN_REVOKED"),
            "expected TOKEN_REVOKED, got: {body}"
        );
    }

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), listener_b).await;
}

#[tokio::test]
#[ignore = "requires PostgreSQL with cloud-billing migrations 001..010 (set ARKHE_TEST_BILLING_DATABASE_URL)"]
async fn revocation_listener_rehydrates_after_disconnect() {
    use std::str::FromStr;

    let url = std::env::var("ARKHE_TEST_BILLING_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .expect("ARKHE_TEST_BILLING_DATABASE_URL or DATABASE_URL must be set");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(url.trim())
        .await
        .expect("connect to PostgreSQL");

    let suffix = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let tenant_id = format!("tenant-revreconn-{suffix}");
    let listener_app_name = format!("arkhe-rev-disc-{suffix}");
    let listener_opts = sqlx::postgres::PgConnectOptions::from_str(url.trim())
        .expect("parse PG URL")
        .application_name(&listener_app_name);
    let listener_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect_with(listener_opts)
        .await
        .expect("connect listener pool");

    let fixture = RevocationTestFixture::new(0x52);
    let now = Utc::now().timestamp();
    let api_keys = Arc::new(arkhe_provenance_mcp::ApiKeyStore::new());
    let km_key = api_keys
        .create(
            Some(&pool),
            &tenant_id,
            &tenant_id,
            &arkhe_provenance_mcp::api_keys::CreateApiKeyRequest {
                name: "rev-reconn-keys-manage".into(),
                seat: Some(tenant_id.clone()),
                scopes: Some(vec!["keys:manage".into(), "verify:read".into()]),
                environment: Some("test".into()),
                expires_in_days: Some(30),
                expires_at: None,
            },
        )
        .await
        .expect("create keys:manage API key");
    let km_bearer = format!("Bearer {}", km_key.secret);

    let rev_a = Arc::new(arkhe_platform::RevocationList::new());
    let rev_b = Arc::new(arkhe_platform::RevocationList::new());
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let listener_handle = arkhe_provenance_mcp::spawn_revocation_listener(
        listener_pool.clone(),
        Arc::clone(&rev_b),
        shutdown_rx,
    );

    // Wait until the listener backend appears in pg_stat_activity.
    let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut listener_pids: Vec<i32> = Vec::new();
    while tokio::time::Instant::now() < wait_deadline {
        let rows: Vec<(i32,)> = sqlx::query_as(
            "SELECT pid FROM pg_stat_activity \
             WHERE application_name = $1 AND pid <> pg_backend_pid()",
        )
        .bind(&listener_app_name)
        .fetch_all(&pool)
        .await
        .expect("query listener pid");
        if !rows.is_empty() {
            listener_pids = rows.into_iter().map(|(pid,)| pid).collect();
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        !listener_pids.is_empty(),
        "expected revocation PgListener backend in pg_stat_activity"
    );

    let addr_a = fixture
        .spawn_instance(
            Some(pool.clone()),
            Arc::clone(&rev_a),
            Arc::clone(&api_keys),
        )
        .await;
    let addr_b = fixture
        .spawn_instance(None, Arc::clone(&rev_b), Arc::clone(&api_keys))
        .await;

    // Force-terminate the listener's PostgreSQL backend connection to simulate a disconnect,
    // then immediately revoke a token on peer instance A while the listener is disconnected.
    for pid in listener_pids {
        let _: (bool,) = sqlx::query_as("SELECT pg_terminate_backend($1)")
            .bind(pid)
            .fetch_one(&pool)
            .await
            .expect("terminate listener backend");
    }

    let jti = format!("jti-after-disc-{suffix}");
    let jwt_bearer = fixture.sign_jwt(&tenant_id, &jti, vec!["verifier".into()], now);
    let client = reqwest::Client::new();
    let revoke_resp = client
        .post(format!("http://{addr_a}/v1/auth/revoke"))
        .header("Authorization", &km_bearer)
        .json(&serde_json::json!({
            "token_id": jti,
            "expires_at": now + 600,
        }))
        .send()
        .await
        .expect("POST /v1/auth/revoke during listener disconnect");
    assert_eq!(revoke_resp.status(), reqwest::StatusCode::OK);

    // Instance B's listener must reconnect, re-hydrate from PostgreSQL, and reject the token.
    let reconn_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !rev_b.is_revoked_for_tenant(&tenant_id, &jti, now)
        && tokio::time::Instant::now() < reconn_deadline
    {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        rev_b.is_revoked_for_tenant(&tenant_id, &jti, now),
        "reconnected listener must re-hydrate missed revocations from PostgreSQL"
    );

    let resp = client
        .post(format!("http://{addr_b}/v1/verify"))
        .header("Authorization", &jwt_bearer)
        .json(&serde_json::json!({}))
        .send()
        .await
        .expect("verify on reconnected instance B");
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
    let body = resp.text().await.unwrap();
    assert!(
        body.contains("TOKEN_REVOKED"),
        "expected TOKEN_REVOKED, got: {body}"
    );

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), listener_handle).await;
}

#[tokio::test]
#[ignore = "requires PostgreSQL with cloud-billing migrations 001..010 (set ARKHE_TEST_BILLING_DATABASE_URL)"]
async fn operator_global_revocation_persists_across_restart() {
    let url = std::env::var("ARKHE_TEST_BILLING_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .expect("ARKHE_TEST_BILLING_DATABASE_URL or DATABASE_URL must be set");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(url.trim())
        .await
        .expect("connect to PostgreSQL");

    let suffix = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let op_tenant = format!("tenant-op-{suffix}");
    let tenant_x = format!("tenant-x-{suffix}");
    let tenant_y = format!("tenant-y-{suffix}");
    let fixture = RevocationTestFixture::new(0x63);
    let now = Utc::now().timestamp();

    let api_keys = Arc::new(arkhe_provenance_mcp::ApiKeyStore::new());
    let op_jwt = fixture.sign_jwt(
        &op_tenant,
        &format!("jti-op-caller-{suffix}"),
        vec!["operator".into()],
        now,
    );
    let global_jti = format!("jti-global-perm-{suffix}");
    let jwt_x = fixture.sign_jwt(&tenant_x, &global_jti, vec!["verifier".into()], now);
    let jwt_y = fixture.sign_jwt(&tenant_y, &global_jti, vec!["verifier".into()], now);

    // Instance A revokes globally with permanent expiry (expires_at = 0).
    let rev_a = Arc::new(arkhe_platform::RevocationList::new());
    let addr_a = fixture
        .spawn_instance(
            Some(pool.clone()),
            Arc::clone(&rev_a),
            Arc::clone(&api_keys),
        )
        .await;
    let client = reqwest::Client::new();
    let revoke_resp = client
        .post(format!("http://{addr_a}/v1/auth/revoke"))
        .header("Authorization", &op_jwt)
        .json(&serde_json::json!({
            "token_id": global_jti,
            "expires_at": 0,
        }))
        .send()
        .await
        .expect("operator global revoke");
    assert_eq!(revoke_resp.status(), reqwest::StatusCode::OK);

    // Restarted Instance C hydrates from PostgreSQL and rejects the token for ANY tenant.
    let rev_c = Arc::new(arkhe_platform::RevocationList::new());
    arkhe_provenance_mcp::hydrate_revocations_from_db(&pool, &rev_c)
        .await
        .expect("hydrate restarted instance C");
    assert!(rev_c.is_revoked(&global_jti, now + 10_000_000));
    // Permanent entries must survive prune_expired.
    rev_c.prune_expired(now + 10_000_000);
    assert!(rev_c.is_revoked(&global_jti, now + 10_000_000));

    let addr_c = fixture
        .spawn_instance(None, Arc::clone(&rev_c), Arc::clone(&api_keys))
        .await;
    for bearer in [&jwt_x, &jwt_y] {
        let resp = client
            .post(format!("http://{addr_c}/v1/verify"))
            .header("Authorization", bearer)
            .json(&serde_json::json!({}))
            .send()
            .await
            .expect("verify on restarted instance C");
        assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
        let body = resp.text().await.unwrap();
        assert!(
            body.contains("TOKEN_REVOKED"),
            "expected TOKEN_REVOKED, got: {body}"
        );
    }
}

#[tokio::test]
async fn alert_delivery_worker_lease_always_exceeds_http_timeout() {
    let lazy_pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgresql://postgres@127.0.0.1:5432/unused")
        .expect("lazy pool");
    let worker = arkhe_provenance_mcp::AlertDeliveryWorker::new(
        lazy_pool,
        Arc::new(arkhe_provenance_mcp::MultiChannelAlertDispatcher::default()),
        Arc::new(MetricsRegistry::default()),
    )
    .with_http_timeout(Duration::from_secs(30))
    .with_lease_duration(Duration::from_secs(5));
    assert!(
        worker.effective_lease_duration() > worker.http_timeout,
        "effective lease ({:?}) must strictly exceed http_timeout ({:?})",
        worker.effective_lease_duration(),
        worker.http_timeout
    );
}

type RecordedWebhooks = Arc<Mutex<Vec<(Option<String>, serde_json::Value)>>>;

async fn spawn_mock_webhook_receiver(
    fail_first_n: u32,
    failure_status: axum::http::StatusCode,
) -> (String, Arc<AtomicU32>, RecordedWebhooks) {
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use axum::{Json, Router};

    #[derive(Clone)]
    struct MockState {
        calls: Arc<AtomicU32>,
        fail_first_n: u32,
        failure_status: StatusCode,
        received: RecordedWebhooks,
    }

    async fn handle_webhook(
        State(state): State<MockState>,
        headers: HeaderMap,
        Json(body): Json<serde_json::Value>,
    ) -> StatusCode {
        let attempt = state.calls.fetch_add(1, Ordering::SeqCst);
        let idem = headers
            .get("idempotency-key")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        state.received.lock().unwrap().push((idem, body));
        if attempt < state.fail_first_n {
            state.failure_status
        } else {
            StatusCode::OK
        }
    }

    let calls = Arc::new(AtomicU32::new(0));
    let received = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .route("/webhook", post(handle_webhook))
        .with_state(MockState {
            calls: Arc::clone(&calls),
            fail_first_n,
            failure_status,
            received: Arc::clone(&received),
        });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock webhook receiver");
    let addr = listener.local_addr().expect("mock webhook addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}/webhook"), calls, received)
}

#[tokio::test]
#[ignore = "requires PostgreSQL with cloud-billing migrations 001..011 (set ARKHE_TEST_BILLING_DATABASE_URL)"]
async fn quota_alert_outbox_recovers_and_delivers_after_restart_and_transient_503() {
    let _guard = QUOTA_ALERT_DB_LOCK.lock().await;
    let url = std::env::var("ARKHE_TEST_BILLING_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .expect("ARKHE_TEST_BILLING_DATABASE_URL or DATABASE_URL must be set");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(url.trim())
        .await
        .expect("connect to PostgreSQL");

    let (webhook_url, calls, received) =
        spawn_mock_webhook_receiver(1, axum::http::StatusCode::SERVICE_UNAVAILABLE).await;

    let suffix = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let now = Utc::now();
    let tid = format!("tenant-outbox-503-{suffix}");

    // Seed billing account, 80% webhook alert rule, and usage crossing 80% directly in PostgreSQL.
    let acc = TenantBillingAccount {
        tenant_id: tid.clone(),
        stripe_customer_id: format!("cus_outbox_503_{suffix}"),
        stripe_subscription_id: Some(format!("sub_outbox_503_{suffix}")),
        plan_tier: "starter".into(),
        status: "active".into(),
        updated_at: now,
    };
    billing_api::pg_upsert_billing_account(&pool, &acc)
        .await
        .expect("upsert billing account");

    let rules = vec![billing_api::QuotaAlertRow {
        tenant_id: tid.clone(),
        threshold_percent: 80,
        enabled: true,
        channel: "webhook".into(),
        destination: webhook_url,
        last_triggered_cycle: None,
        last_triggered_at: None,
    }];
    seed_quota_alert_rules_rls(&pool, &tid, &rules).await;

    let ev_key = format!("outbox-503-ev-{suffix}");
    billing_api::pg_record_meter_event(
        &pool,
        &LedgerMeterEvent {
            tenant_id: tid.clone(),
            seat: "seat-1".into(),
            idempotency_key: ev_key.clone(),
            receipt_id: format!("{:064x}", 50_001u64),
            overall: "PASS".into(),
            units: 1,
            recorded_at: now,
            stripe_usage_record_id: None,
        },
    )
    .await
    .expect("record meter event");
    billing_api::pg_mark_meter_events_synced_batch(
        &pool,
        &tid,
        &[(ev_key, format!("mtr_outbox_503_{suffix}"))],
    )
    .await
    .expect("mark meter event synced");

    // Plan with included_units = 1 -> 1 unit = 100% >= 80% threshold.
    let mut plans =
        arkhe_platform::commercial_plans("USD", String::new(), String::new(), String::new());
    for plan in &mut plans {
        if plan.plan_tier == "starter" {
            plan.included_units = 1;
        }
    }

    // Construct a fresh QuotaAlertEvaluator with EMPTY in-memory BillingLedger and QuotaAlertStore
    // (simulating a cold pod restart with zero in-memory warmup).
    let metrics = Arc::new(MetricsRegistry::default());
    let evaluator = arkhe_provenance_mcp::QuotaAlertEvaluator::new(
        Some(pool.clone()),
        Arc::new(BillingLedger::new()),
        plans,
        Arc::new(arkhe_provenance_mcp::QuotaAlertStore::new()),
        Arc::new(arkhe_provenance_mcp::NoopAlertNotifier),
        Arc::clone(&metrics),
    );
    let eval_report = evaluator.evaluate_at(now).await;
    assert_eq!(eval_report.tenants_checked, 1);
    assert_eq!(eval_report.alerts_triggered, 1);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "evaluator must not do inline HTTP I/O"
    );

    let (cycle_key, _, _) = arkhe_provenance_mcp::meter_worker::current_cycle_window(now);
    let expected_key = format!("quota:{tid}:{cycle_key}:80");

    // Attempt 1: fresh AlertDeliveryWorker claims pending row, receives HTTP 503, and reschedules.
    let dispatcher = Arc::new(
        arkhe_provenance_mcp::MultiChannelAlertDispatcher::new(Duration::from_secs(5), None)
            .with_allow_private_ips_for_tests(true),
    );
    let retry_policy = RetryPolicy {
        max_attempts: 3,
        base_delay: Duration::from_millis(50),
        max_delay: Duration::from_millis(200),
    };
    let worker_1 = arkhe_provenance_mcp::AlertDeliveryWorker::new(
        pool.clone(),
        Arc::clone(&dispatcher) as Arc<dyn arkhe_provenance_mcp::AlertDispatcher>,
        Arc::clone(&metrics),
    )
    .with_worker_id(format!("pod-a-{suffix}"))
    .with_retry_policy(retry_policy);

    let pass1 = worker_1.deliver_once().await;
    assert_eq!(pass1.claimed, 1);
    assert_eq!(pass1.retried, 1);
    assert_eq!(pass1.delivered, 0);
    assert_eq!(metrics.quota_alerts_retried.load(Ordering::Relaxed), 1);

    // Wait for backoff window and run a SECOND fresh AlertDeliveryWorker (simulating another replica).
    tokio::time::sleep(Duration::from_millis(90)).await;
    let worker_2 = arkhe_provenance_mcp::AlertDeliveryWorker::new(
        pool.clone(),
        dispatcher as Arc<dyn arkhe_provenance_mcp::AlertDispatcher>,
        Arc::clone(&metrics),
    )
    .with_worker_id(format!("pod-b-{suffix}"))
    .with_retry_policy(retry_policy);

    let pass2 = worker_2.deliver_once().await;
    assert_eq!(pass2.claimed, 1);
    assert_eq!(pass2.delivered, 1);
    assert_eq!(pass2.retried, 0);
    assert_eq!(metrics.quota_alerts_delivered.load(Ordering::Relaxed), 1);
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // Verify PostgreSQL outbox row transitioned to status = 'delivered' with attempt_count = 2.
    let mut tx = pool.begin().await.expect("begin verify tx");
    sqlx::query(billing_api::SQL_SET_LOCAL_TENANT)
        .bind(&tid)
        .execute(&mut *tx)
        .await
        .expect("set tenant");
    let row: (String, i32, bool) = sqlx::query_as(
        "SELECT status, attempt_count, delivered_at IS NOT NULL
         FROM billing_quota_alert_deliveries
         WHERE tenant_id = $1 AND idempotency_key = $2",
    )
    .bind(&tid)
    .bind(&expected_key)
    .fetch_one(&mut *tx)
    .await
    .expect("read outbox row");
    tx.commit().await.expect("commit verify tx");

    assert_eq!(row.0, "delivered");
    assert_eq!(row.1, 2);
    assert!(row.2, "delivered_at must be populated");

    {
        let payloads = received.lock().unwrap();
        assert_eq!(payloads.len(), 2);
        assert_eq!(payloads[1].0.as_deref(), Some(expected_key.as_str()));
        assert_eq!(payloads[1].1["tenant_id"], tid);
        assert_eq!(payloads[1].1["threshold_percent"], 80);
    }

    disable_quota_alert_rules_rls(&pool, &[tid]).await;
}

#[tokio::test]
#[ignore = "requires PostgreSQL with cloud-billing migrations 001..011 (set ARKHE_TEST_BILLING_DATABASE_URL)"]
async fn quota_alert_outbox_moves_exhausted_deliveries_to_dead_letter() {
    let _guard = QUOTA_ALERT_DB_LOCK.lock().await;
    let url = std::env::var("ARKHE_TEST_BILLING_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .expect("ARKHE_TEST_BILLING_DATABASE_URL or DATABASE_URL must be set");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(url.trim())
        .await
        .expect("connect to PostgreSQL");

    // Mock webhook receiver always returns HTTP 500.
    let (webhook_url, calls, _received) =
        spawn_mock_webhook_receiver(u32::MAX, axum::http::StatusCode::INTERNAL_SERVER_ERROR).await;

    let suffix = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let now = Utc::now();
    let tid = format!("tenant-outbox-dlq-{suffix}");

    let acc = TenantBillingAccount {
        tenant_id: tid.clone(),
        stripe_customer_id: format!("cus_outbox_dlq_{suffix}"),
        stripe_subscription_id: Some(format!("sub_outbox_dlq_{suffix}")),
        plan_tier: "starter".into(),
        status: "active".into(),
        updated_at: now,
    };
    billing_api::pg_upsert_billing_account(&pool, &acc)
        .await
        .expect("upsert billing account");

    let rules = vec![billing_api::QuotaAlertRow {
        tenant_id: tid.clone(),
        threshold_percent: 80,
        enabled: true,
        channel: "webhook".into(),
        destination: webhook_url,
        last_triggered_cycle: None,
        last_triggered_at: None,
    }];
    seed_quota_alert_rules_rls(&pool, &tid, &rules).await;

    let ev_key = format!("outbox-dlq-ev-{suffix}");
    billing_api::pg_record_meter_event(
        &pool,
        &LedgerMeterEvent {
            tenant_id: tid.clone(),
            seat: "seat-1".into(),
            idempotency_key: ev_key.clone(),
            receipt_id: format!("{:064x}", 50_002u64),
            overall: "PASS".into(),
            units: 1,
            recorded_at: now,
            stripe_usage_record_id: None,
        },
    )
    .await
    .expect("record meter event");
    billing_api::pg_mark_meter_events_synced_batch(
        &pool,
        &tid,
        &[(ev_key, format!("mtr_outbox_dlq_{suffix}"))],
    )
    .await
    .expect("mark meter event synced");

    let mut plans =
        arkhe_platform::commercial_plans("USD", String::new(), String::new(), String::new());
    for plan in &mut plans {
        if plan.plan_tier == "starter" {
            plan.included_units = 1;
        }
    }

    let metrics = Arc::new(MetricsRegistry::default());
    let evaluator = arkhe_provenance_mcp::QuotaAlertEvaluator::new(
        Some(pool.clone()),
        Arc::new(BillingLedger::new()),
        plans,
        Arc::new(arkhe_provenance_mcp::QuotaAlertStore::new()),
        Arc::new(arkhe_provenance_mcp::NoopAlertNotifier),
        Arc::clone(&metrics),
    );
    let eval_report = evaluator.evaluate_at(now).await;
    assert_eq!(eval_report.alerts_triggered, 1);

    let (cycle_key, _, _) = arkhe_provenance_mcp::meter_worker::current_cycle_window(now);
    let expected_key = format!("quota:{tid}:{cycle_key}:80");

    let dispatcher = Arc::new(
        arkhe_provenance_mcp::MultiChannelAlertDispatcher::new(Duration::from_secs(5), None)
            .with_allow_private_ips_for_tests(true),
    );
    let worker = arkhe_provenance_mcp::AlertDeliveryWorker::new(
        pool.clone(),
        dispatcher,
        Arc::clone(&metrics),
    )
    .with_worker_id(format!("pod-dlq-{suffix}"))
    .with_retry_policy(RetryPolicy {
        max_attempts: 2,
        base_delay: Duration::from_millis(30),
        max_delay: Duration::from_millis(60),
    });

    // Attempt 1: HTTP 500 -> rescheduled.
    let pass1 = worker.deliver_once().await;
    assert_eq!(pass1.claimed, 1);
    assert_eq!(pass1.retried, 1);
    assert_eq!(pass1.dead_lettered, 0);

    tokio::time::sleep(Duration::from_millis(60)).await;

    // Attempt 2: HTTP 500 -> exhausted retries, moved to dead_letter.
    let pass2 = worker.deliver_once().await;
    assert_eq!(pass2.claimed, 1);
    assert_eq!(pass2.dead_lettered, 1);
    assert_eq!(metrics.quota_alerts_dead_letter.load(Ordering::Relaxed), 1);
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // Prometheus exposition must include the dead_letter counter.
    let prom = metrics.render_prometheus();
    assert!(
        prom.contains("arkhe_billing_quota_alert_deliveries_total{outcome=\"dead_letter\"} 1"),
        "expected dead_letter Prometheus metric, got:\n{prom}"
    );

    // Attempt 3: dead_letter rows are never re-claimed.
    let pass3 = worker.deliver_once().await;
    assert_eq!(pass3.claimed, 0);

    // Verify PostgreSQL row state.
    let mut tx = pool.begin().await.expect("begin verify dlq tx");
    sqlx::query(billing_api::SQL_SET_LOCAL_TENANT)
        .bind(&tid)
        .execute(&mut *tx)
        .await
        .expect("set tenant");
    let row: (String, i32, Option<String>) = sqlx::query_as(
        "SELECT status, attempt_count, last_error
         FROM billing_quota_alert_deliveries
         WHERE tenant_id = $1 AND idempotency_key = $2",
    )
    .bind(&tid)
    .bind(&expected_key)
    .fetch_one(&mut *tx)
    .await
    .expect("read dlq outbox row");
    tx.commit().await.expect("commit verify dlq tx");

    assert_eq!(row.0, "dead_letter");
    assert_eq!(row.1, 2);
    assert!(
        row.2.as_deref().unwrap_or("").contains("500"),
        "expected last_error to record HTTP 500, got {:?}",
        row.2
    );

    disable_quota_alert_rules_rls(&pool, &[tid]).await;
}
