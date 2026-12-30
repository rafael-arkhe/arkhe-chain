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

#[tokio::test]
async fn pg_pool_config_connect_options_disables_statement_cache_by_default() {
    let cfg = PgPoolConfig::default().with_runtime_env("development");
    let opts = cfg
        .connect_options("postgres://arkhe:secret@127.0.0.1:6432/arkhe")
        .expect("PgConnectOptions válido");
    assert!(
        format!("{opts:?}").contains("statement_cache_capacity: 0"),
        "PgPoolConfig::connect_options deve desabilitar statement_cache_capacity por padrão, obtido: {opts:?}"
    );

    let lazy_pool = cfg.build_options().connect_lazy_with(opts);
    let pool_opts_debug = format!("{:?}", lazy_pool.connect_options());
    assert!(
        pool_opts_debug.contains("statement_cache_capacity: 0"),
        "PgPool criado com connect_options deve manter statement_cache_capacity: 0, obtido: {pool_opts_debug}"
    );

    // Quando ARKHE_PG_TRANSACTION_POOLING=true, força 0 mesmo se houver override.
    assert_eq!(
        PgPoolConfig::resolve_statement_cache_capacity_with(|k| match k {
            "ARKHE_PG_TRANSACTION_POOLING" => Some("true".to_string()),
            "ARKHE_PG_STATEMENT_CACHE_CAPACITY" => Some("64".to_string()),
            _ => None,
        }),
        0
    );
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
        runtime_env: None,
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
    fn notify<'a>(
        &'a self,
        notification: &'a arkhe_provenance_mcp::meter_worker::QuotaAlertNotification,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<(), arkhe_provenance_mcp::meter_worker::AlertDeliveryError>,
                > + Send
                + 'a,
        >,
    > {
        self.notifications
            .lock()
            .unwrap()
            .push(notification.clone());
        Box::pin(async { Ok(()) })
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

#[tokio::test]
#[ignore = "requires PostgreSQL with migrations 001..008 (set ARKHE_TEST_BILLING_DATABASE_URL)"]
async fn quota_alert_evaluator_uses_single_read_tx_per_tenant() {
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
}

#[tokio::test]
#[ignore = "requires PostgreSQL with migrations 001..008 (set ARKHE_TEST_BILLING_DATABASE_URL)"]
async fn billing_loops_bound_db_concurrency_without_pool_starvation() {
    let url = std::env::var("ARKHE_TEST_BILLING_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .expect("ARKHE_TEST_BILLING_DATABASE_URL or DATABASE_URL must be set");

    // Default 5-connection pool with tight 500ms acquire_timeout to surface any starvation immediately.
    let cfg = PgPoolConfig {
        max_connections: 5,
        acquire_timeout: Duration::from_millis(500),
        idle_timeout: Duration::from_secs(60),
        max_lifetime: Duration::from_secs(300),
        runtime_env: None,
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

/// Lightweight PostgreSQL wire-protocol v3 TCP proxy that counts every SQL
/// query (`'Q'` Simple Query and `'E'` Extended Query Execute) sent by a
/// `PgPool` without requiring `pg_stat_statements` or superuser privileges.
struct CountingPgProxy {
    local_addr: std::net::SocketAddr,
    query_count: Arc<AtomicUsize>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
}

impl CountingPgProxy {
    async fn start(upstream_url: &str) -> (Self, String) {
        let parsed = reqwest::Url::parse(upstream_url.trim()).expect("parse PostgreSQL URL");
        let host = parsed.host_str().unwrap_or("127.0.0.1").to_string();
        let port = parsed.port().unwrap_or(5432);
        let upstream_addr = format!("{host}:{port}");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind CountingPgProxy listener");
        let local_addr = listener.local_addr().expect("local_addr");
        let query_count = Arc::new(AtomicUsize::new(0));
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

        let counter_clone = Arc::clone(&query_count);
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            loop {
                tokio::select! {
                    accept_res = listener.accept() => {
                        let Ok((client, _)) = accept_res else { break };
                        let upstream = upstream_addr.clone();
                        let counter = Arc::clone(&counter_clone);
                        tokio::spawn(async move {
                            let Ok(server) = tokio::net::TcpStream::connect(&upstream).await else {
                                return;
                            };
                            let _ = client.set_nodelay(true);
                            let _ = server.set_nodelay(true);
                            let (mut c_read, mut c_write) = client.into_split();
                            let (mut s_read, mut s_write) = server.into_split();

                            let s2c = tokio::spawn(async move {
                                let _ = tokio::io::copy(&mut s_read, &mut c_write).await;
                            });

                            // Forward initial startup (and optional SSLRequest).
                            let mut init_hdr = [0u8; 8];
                            if c_read.read_exact(&mut init_hdr).await.is_err() {
                                s2c.abort();
                                return;
                            }
                            let len = u32::from_be_bytes([init_hdr[0], init_hdr[1], init_hdr[2], init_hdr[3]]) as usize;
                            let code = u32::from_be_bytes([init_hdr[4], init_hdr[5], init_hdr[6], init_hdr[7]]);
                            if s_write.write_all(&init_hdr).await.is_err() {
                                s2c.abort();
                                return;
                            }
                            if len == 8 && code == 80_877_103 {
                                // SSLRequest forwarded; now read the real StartupMessage.
                                let mut start_len = [0u8; 4];
                                if c_read.read_exact(&mut start_len).await.is_err() {
                                    s2c.abort();
                                    return;
                                }
                                let slen = u32::from_be_bytes(start_len) as usize;
                                let mut rest = vec![0u8; slen.saturating_sub(4)];
                                if c_read.read_exact(&mut rest).await.is_err() {
                                    s2c.abort();
                                    return;
                                }
                                if s_write.write_all(&start_len).await.is_err()
                                    || s_write.write_all(&rest).await.is_err()
                                {
                                    s2c.abort();
                                    return;
                                }
                            } else if len > 8 {
                                let mut rest = vec![0u8; len - 8];
                                if c_read.read_exact(&mut rest).await.is_err()
                                    || s_write.write_all(&rest).await.is_err()
                                {
                                    s2c.abort();
                                    return;
                                }
                            }

                            // Normal PG v3 message loop: 1-byte type + 4-byte length + payload.
                            let mut hdr = [0u8; 5];
                            while c_read.read_exact(&mut hdr).await.is_ok() {
                                let msg_type = hdr[0];
                                let msg_len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                                if msg_type == b'Q' || msg_type == b'E' {
                                    counter.fetch_add(1, Ordering::SeqCst);
                                }
                                let mut payload = vec![0u8; msg_len.saturating_sub(4)];
                                if c_read.read_exact(&mut payload).await.is_err() {
                                    break;
                                }
                                if s_write.write_all(&hdr).await.is_err()
                                    || s_write.write_all(&payload).await.is_err()
                                {
                                    break;
                                }
                            }
                            s2c.abort();
                        });
                    }
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        let mut proxied = parsed;
        proxied.set_host(Some("127.0.0.1")).expect("set proxy host");
        proxied
            .set_port(Some(local_addr.port()))
            .expect("set proxy port");
        let existing_pairs: Vec<(String, String)> = proxied
            .query_pairs()
            .filter(|(k, _)| k != "sslmode")
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        {
            let mut qp = proxied.query_pairs_mut();
            qp.clear();
            for (k, v) in existing_pairs {
                qp.append_pair(&k, &v);
            }
            qp.append_pair("sslmode", "disable");
        }
        (
            Self {
                local_addr,
                query_count,
                shutdown_tx,
            },
            proxied.to_string(),
        )
    }

    fn count(&self) -> usize {
        self.query_count.load(Ordering::SeqCst)
    }

    fn reset(&self) {
        self.query_count.store(0, Ordering::SeqCst);
    }
}

impl Drop for CountingPgProxy {
    fn drop(&mut self) {
        let _ = self.local_addr;
        let _ = self.shutdown_tx.send(true);
    }
}

#[tokio::test]
#[ignore = "requires PostgreSQL with cloud-billing migrations 001..010 (set ARKHE_TEST_BILLING_DATABASE_URL)"]
async fn hydrate_entitlement_cache_batches_multi_tenant_reads() {
    let url = std::env::var("ARKHE_TEST_BILLING_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .expect("ARKHE_TEST_BILLING_DATABASE_URL or DATABASE_URL must be set");
    let seed_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(5)
        .connect(url.trim())
        .await
        .expect("connect to PostgreSQL");

    let suffix = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let tenant_count = 50usize;
    let mut tenant_ids = Vec::with_capacity(tenant_count);
    for i in 0..tenant_count {
        let tid = format!("tenant-hyd-{suffix}-{i:03}");
        let tier = match i % 3 {
            0 => "starter",
            1 => "pro",
            _ => "enterprise",
        };
        billing_api::pg_upsert_billing_account(
            &seed_pool,
            &TenantBillingAccount {
                tenant_id: tid.clone(),
                stripe_customer_id: format!("cus_hyd_{suffix}_{i:03}"),
                stripe_subscription_id: Some(format!("sub_hyd_{suffix}_{i:03}")),
                plan_tier: tier.into(),
                status: "active".into(),
                updated_at: Utc::now(),
            },
        )
        .await
        .expect("seed tenant_billing_accounts");
        tenant_ids.push(tid);
    }

    // Route hydration queries through CountingPgProxy on a fresh pool to count exact SQL queries.
    let (proxy, proxied_url) = CountingPgProxy::start(&url).await;
    let counted_pool = PgPoolConfig::default()
        .build_options()
        .connect(&proxied_url)
        .await
        .expect("connect counted PgPool");

    // Warm one connection so connection-init statements are excluded from the measurement.
    sqlx::query("SELECT 1")
        .execute(&counted_pool)
        .await
        .expect("warm pool connection");
    proxy.reset();

    let cache = arkhe_platform::EntitlementCache::new();
    let hydrated = arkhe_provenance_mcp::cloud::hydrate_entitlement_cache_from_db(
        &counted_pool,
        &cache,
        &tenant_ids,
    )
    .await;
    let queries_executed = proxy.count();

    assert_eq!(hydrated, tenant_count, "expected all 50 tenants hydrated");
    assert!(
        queries_executed <= 2,
        "hydrating {tenant_count} tenants must execute at most 2 PostgreSQL queries (batched), got {queries_executed}"
    );
    for (i, tid) in tenant_ids.iter().enumerate() {
        let entry = cache
            .get(tid)
            .unwrap_or_else(|| panic!("expected cached entitlement for {tid}"));
        let expected_tier = match i % 3 {
            0 => "starter",
            1 => "pro",
            _ => "enterprise",
        };
        assert_eq!(entry.plan_tier, expected_tier);
        assert_eq!(entry.status, "active");
    }
}

#[tokio::test]
#[ignore = "requires PostgreSQL with cloud-billing migrations 001..010 (set ARKHE_TEST_BILLING_DATABASE_URL)"]
async fn quota_alert_evaluator_batches_multi_tenant_reads_under_app_role() {
    use arkhe_provenance_mcp::billing_api::QuotaAlertRow;
    use arkhe_provenance_mcp::meter_worker::{
        AlertNotifier, QuotaAlertEvaluator, QuotaAlertNotification, QuotaAlertStore,
    };

    struct RecordingNotifier(Mutex<Vec<QuotaAlertNotification>>);
    impl AlertNotifier for RecordingNotifier {
        fn notify<'a>(
            &'a self,
            notification: &'a QuotaAlertNotification,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<(), arkhe_provenance_mcp::meter_worker::AlertDeliveryError>,
                    > + Send
                    + 'a,
            >,
        > {
            self.0.lock().unwrap().push(notification.clone());
            Box::pin(async { Ok(()) })
        }
    }

    let url = std::env::var("ARKHE_TEST_BILLING_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .expect("ARKHE_TEST_BILLING_DATABASE_URL or DATABASE_URL must be set");
    let seed_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(5)
        .connect(url.trim())
        .await
        .expect("connect to PostgreSQL");

    // Verify we are running as the non-superuser NOBYPASSRLS role (`arkhe_cloud_billing_app`)
    // and that direct cross-tenant SELECT without `SET LOCAL app.tenant_id` fails under FORCE RLS.
    let (current_user, rolbypassrls): (String, bool) = sqlx::query_as(
        "SELECT current_user::text, rolbypassrls FROM pg_roles WHERE rolname = current_user",
    )
    .fetch_one(&seed_pool)
    .await
    .expect("query current role");
    assert!(
        !rolbypassrls,
        "test role {current_user} must NOT have BYPASSRLS"
    );
    for (table, query) in [
        (
            "tenant_billing_accounts",
            "SELECT COUNT(*) FROM tenant_billing_accounts",
        ),
        (
            "billing_quota_alerts",
            "SELECT COUNT(*) FROM billing_quota_alerts",
        ),
        (
            "billing_meter_events",
            "SELECT COUNT(*) FROM billing_meter_events",
        ),
    ] {
        let res = sqlx::query(query).fetch_one(&seed_pool).await;
        assert!(
            res.is_err(),
            "direct SELECT on {table} without SET LOCAL app.tenant_id must fail under FORCE RLS for {current_user}"
        );
    }

    let suffix = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let now = Utc::now();
    let tenant_count = 50usize;
    let triggered_tenant_count = 5usize; // First 5 tenants exceed thresholds (80% & 90% of 10 units = 9 units).

    let ledger = Arc::new(BillingLedger::new());
    let alert_store = Arc::new(QuotaAlertStore::new());
    let mut plans =
        arkhe_platform::commercial_plans("USD", String::new(), String::new(), String::new());
    for plan in &mut plans {
        if plan.plan_tier == "starter" {
            plan.included_units = 10;
        }
    }

    for i in 0..tenant_count {
        let tid = format!("tenant-qae-{suffix}-{i:03}");
        let account = TenantBillingAccount {
            tenant_id: tid.clone(),
            stripe_customer_id: format!("cus_qae_{suffix}_{i:03}"),
            stripe_subscription_id: Some(format!("sub_qae_{suffix}_{i:03}")),
            plan_tier: "starter".into(),
            status: "active".into(),
            updated_at: now,
        };
        billing_api::pg_upsert_billing_account(&seed_pool, &account)
            .await
            .expect("seed account");
        ledger.upsert_account(account).expect("in-memory account");

        // Configure mixed thresholds:
        // - Tenants 0..5: enabled 80% and 90% thresholds + 9 units recorded -> 2 alerts each (10 total).
        // - Tenants 5..40: enabled 80% threshold + 2 units recorded -> 0 alerts.
        // - Tenants 40..50: disabled 50% threshold + 9 units recorded -> 0 alerts.
        let rules = if i < triggered_tenant_count {
            vec![
                QuotaAlertRow {
                    tenant_id: tid.clone(),
                    threshold_percent: 80,
                    enabled: true,
                    channel: "email".into(),
                    destination: format!("ops+{i}@example.com"),
                    last_triggered_cycle: None,
                    last_triggered_at: None,
                },
                QuotaAlertRow {
                    tenant_id: tid.clone(),
                    threshold_percent: 90,
                    enabled: true,
                    channel: "webhook".into(),
                    destination: format!("https://hooks.example.com/{i}"),
                    last_triggered_cycle: None,
                    last_triggered_at: None,
                },
            ]
        } else if i < 40 {
            vec![QuotaAlertRow {
                tenant_id: tid.clone(),
                threshold_percent: 80,
                enabled: true,
                channel: "email".into(),
                destination: format!("ops+{i}@example.com"),
                last_triggered_cycle: None,
                last_triggered_at: None,
            }]
        } else {
            vec![QuotaAlertRow {
                tenant_id: tid.clone(),
                threshold_percent: 50,
                enabled: false,
                channel: "email".into(),
                destination: format!("disabled+{i}@example.com"),
                last_triggered_cycle: None,
                last_triggered_at: None,
            }]
        };
        billing_api::pg_replace_quota_alerts(&seed_pool, &tid, &rules)
            .await
            .expect("seed quota alerts");

        let units_to_record = if i < triggered_tenant_count || i >= 40 {
            9usize
        } else {
            2usize
        };
        let mut synced_pairs = Vec::with_capacity(units_to_record);
        for u in 0..units_to_record {
            let idem_key = format!("qae-ev-{suffix}-{i}-{u}");
            billing_api::pg_record_meter_event(
                &seed_pool,
                &LedgerMeterEvent {
                    tenant_id: tid.clone(),
                    seat: "seat-1".into(),
                    idempotency_key: idem_key.clone(),
                    receipt_id: format!("{:064x}", i * 100 + u),
                    overall: "PASS".into(),
                    units: 1,
                    recorded_at: now,
                    stripe_usage_record_id: None,
                },
            )
            .await
            .expect("seed meter event");
            synced_pairs.push((idem_key, format!("mtr_qae_{suffix}_{i}_{u}")));
        }
        billing_api::pg_mark_meter_events_synced_batch(&seed_pool, &tid, &synced_pairs)
            .await
            .expect("mark seeded meter events synced");
    }

    let (proxy, proxied_url) = CountingPgProxy::start(&url).await;
    let counted_pool = PgPoolConfig::default()
        .build_options()
        .connect(&proxied_url)
        .await
        .expect("connect counted PgPool");
    sqlx::query("SELECT 1")
        .execute(&counted_pool)
        .await
        .expect("warm pool connection");

    let notifier = Arc::new(RecordingNotifier(Mutex::new(Vec::new())));
    let metrics = Arc::new(MetricsRegistry::default());
    let evaluator = QuotaAlertEvaluator::new(
        Some(counted_pool),
        ledger,
        plans,
        alert_store,
        notifier.clone(),
        metrics.clone(),
    );

    // Pass 1: 1 batch read query + 5 tenant RLS write transactions (grouped 2 alerts/tenant).
    proxy.reset();
    let pass1 = evaluator.evaluate_at(now).await;
    let pass1_queries = proxy.count();
    assert_eq!(pass1.tenants_checked, 40, "40 tenants have enabled rules");
    assert_eq!(
        pass1.alerts_triggered, 10,
        "5 tenants x 2 thresholds = 10 triggered alerts"
    );
    assert_eq!(pass1.alerts_skipped_idempotent, 0);
    assert_eq!(metrics.quota_alerts_triggered.load(Ordering::Relaxed), 10);
    assert_eq!(notifier.0.lock().unwrap().len(), 10);
    // Expected: 1 batch read + 5 * (BEGIN + set_config + 2*(INSERT + UPDATE) + COMMIT) = 36 queries.
    // Sequential per-tenant reads alone would execute 50 * 3 * 4 = 600+ queries.
    assert!(
        pass1_queries <= 45,
        "pass 1 must batch reads in O(ceil(T/B)) queries; got {pass1_queries} queries"
    );

    // Pass 2 (idempotent): 0 newly triggered alerts, 10 skipped idempotently.
    proxy.reset();
    let pass2 = evaluator.evaluate_at(now).await;
    let pass2_queries = proxy.count();
    assert_eq!(pass2.tenants_checked, 40);
    assert_eq!(pass2.alerts_triggered, 0);
    assert_eq!(pass2.alerts_skipped_idempotent, 10);
    assert_eq!(
        metrics.quota_alerts_triggered.load(Ordering::Relaxed),
        10,
        "idempotent pass must not increment quota_alerts_triggered"
    );
    assert_eq!(notifier.0.lock().unwrap().len(), 10);
    // Expected: 1 batch read + 5 * (BEGIN + set_config + 2*INSERT + COMMIT) = 26 queries.
    assert!(
        pass2_queries <= 35,
        "pass 2 must batch reads in O(ceil(T/B)) queries; got {pass2_queries} queries"
    );
}

#[tokio::test]
#[ignore = "requires PostgreSQL with cloud-billing migrations 001..010 (set ARKHE_TEST_BILLING_DATABASE_URL)"]
async fn batch_billing_200_tenant_benchmark() {
    use arkhe_provenance_mcp::billing_api::QuotaAlertRow;
    use arkhe_provenance_mcp::meter_worker::{
        LoggingAlertNotifier, QuotaAlertEvaluator, QuotaAlertStore,
    };

    let url = std::env::var("ARKHE_TEST_BILLING_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .expect("ARKHE_TEST_BILLING_DATABASE_URL or DATABASE_URL must be set");
    let seed_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(5)
        .connect(url.trim())
        .await
        .expect("connect to PostgreSQL");

    let suffix = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let now = Utc::now();
    let tenant_count = 200usize;
    let mut tenant_ids = Vec::with_capacity(tenant_count);
    let ledger = Arc::new(BillingLedger::new());
    let alert_store = Arc::new(QuotaAlertStore::new());
    let mut plans =
        arkhe_platform::commercial_plans("USD", String::new(), String::new(), String::new());
    for plan in &mut plans {
        if plan.plan_tier == "starter" {
            plan.included_units = 100;
        }
    }

    for i in 0..tenant_count {
        let tid = format!("tenant-bench-{suffix}-{i:03}");
        let account = TenantBillingAccount {
            tenant_id: tid.clone(),
            stripe_customer_id: format!("cus_bench_{suffix}_{i:03}"),
            stripe_subscription_id: Some(format!("sub_bench_{suffix}_{i:03}")),
            plan_tier: "starter".into(),
            status: "active".into(),
            updated_at: now,
        };
        billing_api::pg_upsert_billing_account(&seed_pool, &account)
            .await
            .expect("seed account");
        ledger.upsert_account(account).expect("in-memory account");
        billing_api::pg_replace_quota_alerts(
            &seed_pool,
            &tid,
            &[QuotaAlertRow {
                tenant_id: tid.clone(),
                threshold_percent: 80,
                enabled: true,
                channel: "email".into(),
                destination: format!("bench+{i}@example.com"),
                last_triggered_cycle: None,
                last_triggered_at: None,
            }],
        )
        .await
        .expect("seed quota alert");
        let bench_key = format!("bench-ev-{suffix}-{i}");
        billing_api::pg_record_meter_event(
            &seed_pool,
            &LedgerMeterEvent {
                tenant_id: tid.clone(),
                seat: "seat-1".into(),
                idempotency_key: bench_key.clone(),
                receipt_id: format!("{:064x}", 10_000 + i),
                overall: "PASS".into(),
                units: 1,
                recorded_at: now,
                stripe_usage_record_id: None,
            },
        )
        .await
        .expect("seed meter event");
        billing_api::pg_mark_meter_events_synced_batch(
            &seed_pool,
            &tid,
            &[(bench_key, format!("mtr_bench_{suffix}_{i}"))],
        )
        .await
        .expect("mark benchmark meter event synced");
        tenant_ids.push(tid);
    }

    let (proxy, proxied_url) = CountingPgProxy::start(&url).await;
    let counted_pool = PgPoolConfig::default()
        .build_options()
        .connect(&proxied_url)
        .await
        .expect("connect counted PgPool");
    sqlx::query("SELECT 1")
        .execute(&counted_pool)
        .await
        .expect("warm pool");

    // Benchmark 1: hydrate_entitlement_cache_from_db for 200 tenants
    proxy.reset();
    let t0 = std::time::Instant::now();
    let cache = arkhe_platform::EntitlementCache::new();
    let hydrated = arkhe_provenance_mcp::cloud::hydrate_entitlement_cache_from_db(
        &counted_pool,
        &cache,
        &tenant_ids,
    )
    .await;
    let hyd_elapsed = t0.elapsed();
    let hyd_queries = proxy.count();
    assert_eq!(hydrated, tenant_count);
    assert!(
        hyd_queries <= 2,
        "200-tenant hydration must execute <= 2 queries, got {hyd_queries}"
    );

    // Benchmark 2: QuotaAlertEvaluator::evaluate_at for 200 tenants (read-only path, 0 triggered)
    let evaluator = QuotaAlertEvaluator::new(
        Some(counted_pool),
        ledger,
        plans,
        alert_store,
        Arc::new(LoggingAlertNotifier),
        Arc::new(MetricsRegistry::default()),
    );
    proxy.reset();
    let t1 = std::time::Instant::now();
    let report = evaluator.evaluate_at(now).await;
    let qae_elapsed = t1.elapsed();
    let qae_queries = proxy.count();
    assert_eq!(report.tenants_checked, tenant_count as u64);
    assert_eq!(report.alerts_triggered, 0);
    assert!(
        qae_queries <= 2,
        "200-tenant quota alert read evaluation must execute <= 2 queries, got {qae_queries}"
    );

    eprintln!(
        "200-tenant benchmark:\n  \
         hydrate_entitlement_cache_from_db: queries={hyd_queries}, elapsed={hyd_elapsed:?}\n  \
         QuotaAlertEvaluator::evaluate_at:  queries={qae_queries}, elapsed={qae_elapsed:?}"
    );
}

#[tokio::test]
#[ignore = "requires PostgreSQL with cloud-billing migrations 001..011 (set ARKHE_TEST_BILLING_DATABASE_URL)"]
async fn quota_alert_evaluator_discovers_and_delivers_after_restart_from_postgres() {
    use arkhe_provenance_mcp::meter_worker::{
        HttpWebhookAlertNotifier, QuotaAlertEvaluator, QuotaAlertNotification, QuotaAlertStore,
        RetryPolicy,
    };
    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::routing::post;
    use axum::Router;

    let url = std::env::var("ARKHE_TEST_BILLING_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .expect("ARKHE_TEST_BILLING_DATABASE_URL or DATABASE_URL must be set");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(5)
        .connect(url.trim())
        .await
        .expect("connect to PostgreSQL");

    // Local mock webhook receiver verifying real HTTP JSON delivery from HttpWebhookAlertNotifier.
    let delivered: Arc<Mutex<Vec<QuotaAlertNotification>>> = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .route(
            "/quota-webhook",
            post(
                |State(buf): State<Arc<Mutex<Vec<QuotaAlertNotification>>>>,
                 body: axum::body::Bytes| async move {
                    let notif: QuotaAlertNotification =
                        serde_json::from_slice(&body).expect("valid quota alert JSON");
                    buf.lock().unwrap().push(notif);
                    StatusCode::OK
                },
            ),
        )
        .with_state(Arc::clone(&delivered));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let webhook_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let webhook_url = format!("http://{webhook_addr}/quota-webhook");

    let suffix = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let tenant_id = format!("tenant-restart-pg-{suffix}");
    let now = Utc::now();

    // Seed billing account, enabled webhook alert rule (80%), and usage >= 80% in PostgreSQL ONLY.
    billing_api::pg_upsert_billing_account(
        &pool,
        &TenantBillingAccount {
            tenant_id: tenant_id.clone(),
            stripe_customer_id: format!("cus_restart_{suffix}"),
            stripe_subscription_id: Some(format!("sub_restart_{suffix}")),
            plan_tier: "starter".into(),
            status: "active".into(),
            updated_at: now,
        },
    )
    .await
    .expect("seed billing account");

    seed_quota_alert_rules_rls(
        &pool,
        &tenant_id,
        &[billing_api::QuotaAlertRow {
            tenant_id: tenant_id.clone(),
            threshold_percent: 80,
            enabled: true,
            channel: "webhook".into(),
            destination: webhook_url.clone(),
            last_triggered_cycle: None,
            last_triggered_at: None,
        }],
    )
    .await;

    for i in 0..2u64 {
        billing_api::pg_record_meter_event(
            &pool,
            &LedgerMeterEvent {
                tenant_id: tenant_id.clone(),
                seat: "seat-restart".into(),
                idempotency_key: format!("restart-ev-{suffix}-{i}"),
                receipt_id: format!("{:064x}", 999_001u64 + i),
                overall: "PASS".into(),
                units: 1,
                recorded_at: now,
                stripe_usage_record_id: None,
            },
        )
        .await
        .expect("seed meter event");
    }

    // Simulate fresh pod restart: completely empty in-memory QuotaAlertStore and BillingLedger.
    let empty_ledger = Arc::new(BillingLedger::new());
    let empty_alerts = Arc::new(QuotaAlertStore::new());
    let mut plans =
        arkhe_platform::commercial_plans("USD", String::new(), String::new(), String::new());
    for plan in &mut plans {
        if plan.plan_tier == "starter" {
            plan.included_units = 2;
        }
    }

    let notifier = Arc::new(
        HttpWebhookAlertNotifier::new(RetryPolicy {
            max_attempts: 2,
            base_delay: Duration::from_millis(5),
            max_delay: Duration::from_millis(20),
        })
        .with_allow_private_addrs_for_testing(true),
    );
    let metrics = Arc::new(MetricsRegistry::default());
    let evaluator = QuotaAlertEvaluator::new(
        Some(pool.clone()),
        empty_ledger,
        plans,
        empty_alerts,
        notifier,
        Arc::clone(&metrics),
    );

    let report = evaluator.evaluate_at(now).await;
    assert!(
        report.tenants_checked >= 1,
        "fresh evaluator must discover persisted tenant from PostgreSQL"
    );
    assert!(
        report.alerts_triggered >= 1,
        "fresh evaluator must trigger persisted threshold alert"
    );
    assert_eq!(report.alerts_failed, 0);

    let received = delivered.lock().unwrap().clone();
    assert!(
        received.iter().any(|n| {
            n.tenant_id == tenant_id
                && n.threshold_percent == 80
                && n.channel == "webhook"
                && n.destination == webhook_url
                && n.current_units == 2
                && n.usage_percent == 100
        }),
        "expected HTTP webhook delivery for {tenant_id}, got: {received:?}"
    );

    // Re-evaluating the same cycle must remain idempotent (no duplicate webhook delivery).
    let count_before = delivered.lock().unwrap().len();
    let second_report = evaluator.evaluate_at(now).await;
    assert_eq!(second_report.alerts_triggered, 0);
    assert_eq!(delivered.lock().unwrap().len(), count_before);
}

#[tokio::test]
#[ignore = "requires PostgreSQL with cloud-billing migrations 001..015 (set ARKHE_TEST_BILLING_DATABASE_URL and ARKHE_TEST_ANALYTICS_REFRESH_DATABASE_URL)"]
async fn test_revenue_analytics_rls_isolation_refresh_and_scd2_cohorts() {
    use arkhe_provenance_mcp::billing_pg::{
        pg_query_retention_cohort_monthly, pg_query_tenant_mrr_monthly,
        pg_refresh_revenue_analytics_mvs, SQL_SET_LOCAL_TENANT,
    };
    use chrono::{NaiveDate, TimeZone};

    let app_url = std::env::var("ARKHE_TEST_BILLING_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .expect("ARKHE_TEST_BILLING_DATABASE_URL ou DATABASE_URL deve estar definido");
    let refresh_url = std::env::var("ARKHE_TEST_ANALYTICS_REFRESH_DATABASE_URL")
        .expect("ARKHE_TEST_ANALYTICS_REFRESH_DATABASE_URL deve estar definido");

    let app_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(5)
        .connect(app_url.trim())
        .await
        .expect("conectar ao PostgreSQL com arkhe_cloud_billing_app");
    let refresh_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(5)
        .connect(refresh_url.trim())
        .await
        .expect("conectar ao PostgreSQL com papel de refresh analítico");

    // 1. Validar que ambos os papéis são não-superuser e NOBYPASSRLS.
    for (label, pool) in [("app", &app_pool), ("refresh", &refresh_pool)] {
        let (role_name, rolsuper, rolbypassrls): (String, bool, bool) = sqlx::query_as(
            "SELECT current_user::text, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user",
        )
        .fetch_one(pool)
        .await
        .expect("consultar atributos do papel atual");
        assert!(
            !rolsuper && !rolbypassrls,
            "papel {label} ({role_name}) deve ser NOSUPERUSER e NOBYPASSRLS"
        );
    }

    // 2. Isolamento total das MVs e segregação de refresh para arkhe_cloud_billing_app.
    for (label, sql) in [
        (
            "mv_tenant_mrr_monthly",
            "SELECT COUNT(*) FROM public.mv_tenant_mrr_monthly",
        ),
        (
            "mv_tenant_retention_cohort_monthly",
            "SELECT COUNT(*) FROM public.mv_tenant_retention_cohort_monthly",
        ),
        (
            "v_tenant_mrr_monthly",
            "SELECT COUNT(*) FROM public.v_tenant_mrr_monthly",
        ),
    ] {
        let res = sqlx::query(sql).fetch_one(&app_pool).await;
        assert!(
            res.is_err(),
            "arkhe_cloud_billing_app não pode consultar {label} diretamente"
        );
    }
    let app_refresh_res = pg_refresh_revenue_analytics_mvs(&app_pool).await;
    assert!(
        app_refresh_res.is_err(),
        "arkhe_cloud_billing_app não pode executar arkhe_refresh_revenue_analytics_mvs()"
    );

    // Sem SET LOCAL app.tenant_id, a RPC SECURITY DEFINER deve falhar fechado via arkhe_assert_tenant().
    let no_tenant_rpc =
        sqlx::query("SELECT * FROM public.arkhe_query_tenant_mrr_monthly($1::date, $2::date)")
            .bind(NaiveDate::from_ymd_opt(2026, 1, 1).unwrap())
            .bind(NaiveDate::from_ymd_opt(2026, 12, 1).unwrap())
            .fetch_all(&app_pool)
            .await;
    assert!(
        no_tenant_rpc.is_err(),
        "arkhe_query_tenant_mrr_monthly sem app.tenant_id deve falhar fechado"
    );

    // 3. Semear dois tenants distintos sob FORCE RLS com intervalos SCD2 multi-mês e fatos de receita.
    let suffix = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let tenant_a = format!("tenant-analytics-a-{suffix}");
    let tenant_b = format!("tenant-analytics-b-{suffix}");
    let def_version = format!("saas-metrics-v1-test-{suffix}");

    let jan_10 = Utc.with_ymd_and_hms(2026, 1, 10, 12, 0, 0).unwrap();
    let feb_10 = Utc.with_ymd_and_hms(2026, 2, 10, 12, 0, 0).unwrap();
    let mar_15 = Utc.with_ymd_and_hms(2026, 3, 15, 12, 0, 0).unwrap();

    // Tenant A: ativo em jan..mar (intervalo [2026-01-10, 2026-03-15)), depois cancelamento voluntário em mar.
    {
        let mut tx = app_pool.begin().await.expect("begin tx tenant_a");
        sqlx::query(SQL_SET_LOCAL_TENANT)
            .bind(&tenant_a)
            .execute(&mut *tx)
            .await
            .expect("set local tenant_a");
        sqlx::query(
            "INSERT INTO dim_tenant_subscription_scd2 \
             (tenant_id, stripe_customer_id, stripe_subscription_id, plan_tier, status, churn_kind, \
              definition_version, source_event_id, source_event_type, valid_from, valid_to, is_current) \
             VALUES ($1, $2, $3, 'pro', 'active', NULL, $4, $5, 'customer.subscription.created', $6, $7, false)",
        )
        .bind(&tenant_a)
        .bind(format!("cus_a_{suffix}"))
        .bind(format!("sub_a_{suffix}"))
        .bind(&def_version)
        .bind(format!("evt_a_scd1_{suffix}"))
        .bind(jan_10)
        .bind(mar_15)
        .execute(&mut *tx)
        .await
        .expect("insert scd2 v1 tenant_a");

        sqlx::query(
            "INSERT INTO dim_tenant_subscription_scd2 \
             (tenant_id, stripe_customer_id, stripe_subscription_id, plan_tier, status, churn_kind, \
              definition_version, source_event_id, source_event_type, valid_from, valid_to, is_current) \
             VALUES ($1, $2, $3, 'pro', 'canceled', 'voluntary', $4, $5, 'customer.subscription.deleted', $6, NULL, true)",
        )
        .bind(&tenant_a)
        .bind(format!("cus_a_{suffix}"))
        .bind(format!("sub_a_{suffix}"))
        .bind(&def_version)
        .bind(format!("evt_a_scd2_{suffix}"))
        .bind(mar_15)
        .execute(&mut *tx)
        .await
        .expect("insert scd2 v2 tenant_a");

        for (evt_id, occurred_at, gross, psp, tax, ai) in [
            (
                format!("evt_a_paid_jan_{suffix}"),
                jan_10,
                29_900i64,
                900i64,
                1_500i64,
                500i64,
            ),
            (
                format!("evt_a_paid_feb_{suffix}"),
                feb_10,
                29_900i64,
                900i64,
                1_500i64,
                700i64,
            ),
        ] {
            sqlx::query(
                "INSERT INTO fact_billing_revenue_events \
                 (tenant_id, event_id, event_type, stripe_invoice_id, stripe_subscription_id, \
                  plan_tier, status, currency, gross_amount_minor, psp_fees_minor, taxes_minor, \
                  ai_inference_cost_minor, churn_kind, definition_version, occurred_at) \
                 VALUES ($1, $2, 'invoice.paid', $3, $4, 'pro', 'paid', 'BRL', $5, $6, $7, $8, NULL, $9, $10)",
            )
            .bind(&tenant_a)
            .bind(&evt_id)
            .bind(format!("in_{evt_id}"))
            .bind(format!("sub_a_{suffix}"))
            .bind(gross)
            .bind(psp)
            .bind(tax)
            .bind(ai)
            .bind(&def_version)
            .bind(occurred_at)
            .execute(&mut *tx)
            .await
            .expect("insert fact tenant_a");
        }
        tx.commit().await.expect("commit tenant_a");
    }

    // Tenant B: ativo em jan..fev, depois churn involuntário em fev + receita em jan.
    {
        let mut tx = app_pool.begin().await.expect("begin tx tenant_b");
        sqlx::query(SQL_SET_LOCAL_TENANT)
            .bind(&tenant_b)
            .execute(&mut *tx)
            .await
            .expect("set local tenant_b");
        sqlx::query(
            "INSERT INTO dim_tenant_subscription_scd2 \
             (tenant_id, stripe_customer_id, stripe_subscription_id, plan_tier, status, churn_kind, \
              definition_version, source_event_id, source_event_type, valid_from, valid_to, is_current) \
             VALUES ($1, $2, $3, 'enterprise', 'active', NULL, $4, $5, 'customer.subscription.created', $6, $7, false)",
        )
        .bind(&tenant_b)
        .bind(format!("cus_b_{suffix}"))
        .bind(format!("sub_b_{suffix}"))
        .bind(&def_version)
        .bind(format!("evt_b_scd1_{suffix}"))
        .bind(jan_10)
        .bind(feb_10)
        .execute(&mut *tx)
        .await
        .expect("insert scd2 v1 tenant_b");

        sqlx::query(
            "INSERT INTO dim_tenant_subscription_scd2 \
             (tenant_id, stripe_customer_id, stripe_subscription_id, plan_tier, status, churn_kind, \
              definition_version, source_event_id, source_event_type, valid_from, valid_to, is_current) \
             VALUES ($1, $2, $3, 'enterprise', 'unpaid', 'involuntary', $4, $5, 'invoice.payment_failed', $6, NULL, true)",
        )
        .bind(&tenant_b)
        .bind(format!("cus_b_{suffix}"))
        .bind(format!("sub_b_{suffix}"))
        .bind(&def_version)
        .bind(format!("evt_b_scd2_{suffix}"))
        .bind(feb_10)
        .execute(&mut *tx)
        .await
        .expect("insert scd2 v2 tenant_b");

        sqlx::query(
            "INSERT INTO fact_billing_revenue_events \
             (tenant_id, event_id, event_type, stripe_invoice_id, stripe_subscription_id, \
              plan_tier, status, currency, gross_amount_minor, psp_fees_minor, taxes_minor, \
              ai_inference_cost_minor, churn_kind, definition_version, occurred_at) \
             VALUES ($1, $2, 'invoice.paid', $3, $4, 'enterprise', 'paid', 'USD', 99000, 2000, 5000, 3000, NULL, $5, $6)",
        )
        .bind(&tenant_b)
        .bind(format!("evt_b_paid_jan_{suffix}"))
        .bind(format!("in_b_jan_{suffix}"))
        .bind(format!("sub_b_{suffix}"))
        .bind(&def_version)
        .bind(jan_10)
        .execute(&mut *tx)
        .await
        .expect("insert fact tenant_b");

        tx.commit().await.expect("commit tenant_b");
    }

    // 4. Refresh concorrente executado exclusivamente pelo papel dedicado.
    pg_refresh_revenue_analytics_mvs(&refresh_pool)
        .await
        .expect(
            "papel arkhe_cloud_billing_analytics_refresh deve executar refresh concorrente das MVs",
        );

    // 5. Consulta MRR via RPC SECURITY DEFINER com isolamento estrito por tenant.
    let jan_1 = NaiveDate::from_ymd_opt(2026, 1, 1).unwrap();
    let feb_1 = NaiveDate::from_ymd_opt(2026, 2, 1).unwrap();
    let mar_1 = NaiveDate::from_ymd_opt(2026, 3, 1).unwrap();

    let mrr_a = pg_query_tenant_mrr_monthly(&app_pool, &tenant_a, jan_1, feb_1)
        .await
        .expect("consultar MRR do tenant_a via RPC");
    assert_eq!(
        mrr_a.len(),
        2,
        "tenant_a deve enxergar exatamente seus 2 meses (jan e fev)"
    );
    assert!(
        mrr_a.iter().all(|r| r.tenant_id == tenant_a),
        "RPC MRR jamais pode vazar dados de outro tenant para tenant_a"
    );
    assert_eq!(mrr_a[0].revenue_month, jan_1);
    assert_eq!(mrr_a[0].gross_mrr_minor, 29_900);
    assert_eq!(mrr_a[0].contribution_mrr_minor, 27_000);
    assert_eq!(mrr_a[1].revenue_month, feb_1);
    assert_eq!(mrr_a[1].contribution_mrr_minor, 26_800);

    let mrr_b = pg_query_tenant_mrr_monthly(&app_pool, &tenant_b, jan_1, feb_1)
        .await
        .expect("consultar MRR do tenant_b via RPC");
    assert_eq!(
        mrr_b.len(),
        1,
        "tenant_b deve enxergar apenas seu mês pago (jan)"
    );
    assert_eq!(mrr_b[0].tenant_id, tenant_b);
    assert_eq!(mrr_b[0].gross_mrr_minor, 99_000);
    assert_eq!(mrr_b[0].contribution_mrr_minor, 89_000);

    // 6. Verificar expansão mensal SCD2 via generate_series na MV de coortes usando o papel de analytics.
    let cohorts = pg_query_retention_cohort_monthly(&refresh_pool, jan_1, feb_1)
        .await
        .expect("consultar MV de coortes pelo papel de analytics");
    let pro_cohorts: Vec<_> = cohorts
        .iter()
        .filter(|r| r.definition_version == def_version && r.plan_tier == "pro")
        .collect();
    assert!(
        pro_cohorts.iter().any(|r| {
            r.cohort_month == jan_1
                && r.activity_month == jan_1
                && r.month_offset == 0
                && r.retained_tenants == 1
        }),
        "coorte pro deve registrar retenção no mês 0 (jan): {pro_cohorts:?}"
    );
    assert!(
        pro_cohorts.iter().any(|r| {
            r.cohort_month == jan_1
                && r.activity_month == feb_1
                && r.month_offset == 1
                && r.retained_tenants == 1
        }),
        "generate_series deve expandir o intervalo SCD2 de tenant_a para o mês intermediário (fev / offset 1): {pro_cohorts:?}"
    );
    assert!(
        pro_cohorts.iter().any(|r| {
            r.cohort_month == jan_1
                && r.activity_month == mar_1
                && r.month_offset == 2
                && r.voluntary_churn_tenants == 1
        }),
        "coorte pro deve registrar churn voluntário no mês 2 (mar): {pro_cohorts:?}"
    );

    let enterprise_cohorts: Vec<_> = cohorts
        .iter()
        .filter(|r| r.definition_version == def_version && r.plan_tier == "enterprise")
        .collect();
    assert!(
        enterprise_cohorts.iter().any(|r| {
            r.cohort_month == jan_1
                && r.activity_month == feb_1
                && r.month_offset == 1
                && r.involuntary_churn_tenants == 1
        }),
        "coorte enterprise deve registrar churn involuntário no mês 1 (fev): {enterprise_cohorts:?}"
    );
}
