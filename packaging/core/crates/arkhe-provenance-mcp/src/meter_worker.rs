//! Background reconciliation and metering worker that discovers unsent
//! `billing_meter_events` rows from PostgreSQL via `arkhe_discover_unsent_meter_tenants`
//! (and in-memory `BillingLedger` for single-node/tests) and flushes them to
//! Stripe Meter Events using `arkhe_platform::build_stripe_usage_payload` with
//! exponential retry backoff.

use crate::billing_api::{self, StripeApiClient, StripeApiError};
use crate::cloud::MetricsRegistry;
use arkhe_platform::{
    build_stripe_usage_payload, BillingLedger, CommercialPlan, LedgerMeterEvent,
    StripeBillingConfig, StripeUsagePayload,
};
use chrono::{DateTime, Datelike, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use std::collections::{BTreeMap, HashSet};
use std::future::Future;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;

/// Default upper bound on concurrent in-flight Stripe meter event API calls.
pub const DEFAULT_MAX_CONCURRENCY: usize = 16;

/// Upper bound on concurrent DB query operations to protect `PgPool`.
const MAX_CONCURRENT_DB_OPS: usize = 2;

/// Upper bound on concurrent per-tenant advisory lock connections.
const MAX_CONCURRENT_TENANT_LOCKS: usize = 4;

/// Compute `(max_locked_tenants, max_db_ops)` strictly bounded below `pool_max_connections`
/// so advisory lock connections never starve database queries on `PgPool`.
pub(crate) fn compute_tenant_lock_concurrency(pool_max_connections: u32) -> (usize, usize) {
    let pool_max = pool_max_connections as usize;
    if pool_max <= 2 {
        return (1, 1);
    }
    let max_locked_tenants = ((pool_max - 1) / 2).clamp(1, MAX_CONCURRENT_TENANT_LOCKS);
    let max_db_ops = pool_max
        .saturating_sub(max_locked_tenants)
        .saturating_sub(1)
        .clamp(1, MAX_CONCURRENT_DB_OPS);
    (max_locked_tenants, max_db_ops)
}

/// Exponential retry backoff policy for transient Stripe API failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    pub max_attempts: u32,
    pub base_delay: Duration,
    pub max_delay: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 4,
            base_delay: Duration::from_millis(200),
            max_delay: Duration::from_secs(5),
        }
    }
}

impl RetryPolicy {
    /// Compute the backoff delay for 0-indexed `attempt` (0 = first retry).
    pub fn delay_for_attempt(&self, attempt: u32) -> Duration {
        let shift = attempt.min(16);
        let factor = 1u32 << shift;
        self.base_delay.saturating_mul(factor).min(self.max_delay)
    }
}

/// Summary of one metering flush pass.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SyncPassReport {
    pub flushed: u64,
    pub skipped_no_account: u64,
    pub failed: u64,
    pub retries: u64,
}

struct StripeDeliveryOutcome {
    tenant_id: String,
    idempotency_key: String,
    retries: u64,
    result: Result<String, ()>,
}

async fn deliver_to_stripe(
    stripe_client: Arc<dyn StripeApiClient>,
    metrics: Arc<MetricsRegistry>,
    stripe_sem: Arc<Semaphore>,
    retry_policy: RetryPolicy,
    tenant_id: String,
    idempotency_key: String,
    payload: StripeUsagePayload,
) -> StripeDeliveryOutcome {
    let mut attempt = 0u32;
    let mut retries = 0u64;
    let max_attempts = retry_policy.max_attempts.max(1);
    loop {
        let send_res = {
            let _permit = stripe_sem
                .acquire()
                .await
                .expect("stripe concurrency semaphore should never be closed");
            stripe_client.send_meter_event(&payload).await
        };
        match send_res {
            Ok(record_id) => {
                return StripeDeliveryOutcome {
                    tenant_id,
                    idempotency_key,
                    retries,
                    result: Ok(record_id),
                };
            }
            Err(StripeApiError {
                retryable: true,
                message,
                status_code,
            }) if attempt + 1 < max_attempts => {
                let delay = retry_policy.delay_for_attempt(attempt);
                attempt += 1;
                retries += 1;
                metrics.meter_sync_retries.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    tenant_id = %tenant_id,
                    idempotency_key = %idempotency_key,
                    attempt,
                    status_code,
                    delay_ms = delay.as_millis() as u64,
                    error = %message,
                    "retrying stripe meter event submission after backoff"
                );
                tokio::time::sleep(delay).await;
            }
            Err(err) => {
                tracing::error!(
                    tenant_id = %tenant_id,
                    idempotency_key = %idempotency_key,
                    error = %err,
                    "stripe meter event submission failed permanently or exhausted retries"
                );
                return StripeDeliveryOutcome {
                    tenant_id,
                    idempotency_key,
                    retries,
                    result: Err(()),
                };
            }
        }
    }
}

/// Execute a single tenant's meter flush under a bounded per-tenant lock,
/// skipping the tenant when another replica holds the lock and ALWAYS releasing
/// the lock before exiting (on both success and error).
#[allow(clippy::too_many_arguments)]
async fn flush_tenant_with_lock<
    L,
    TryLockFn,
    TryLockFut,
    FetchFn,
    FetchFut,
    MarkFn,
    MarkFut,
    ReleaseFn,
    ReleaseFut,
>(
    tenant_id: String,
    stripe_customer_id: String,
    ledger: Arc<BillingLedger>,
    stripe_config: StripeBillingConfig,
    stripe_client: Arc<dyn StripeApiClient>,
    metrics: Arc<MetricsRegistry>,
    retry_policy: RetryPolicy,
    stripe_sem: Arc<Semaphore>,
    lock_sem: Arc<Semaphore>,
    try_acquire_lock: TryLockFn,
    fetch_rows: FetchFn,
    mark_synced_batch: MarkFn,
    release_lock: ReleaseFn,
) -> SyncPassReport
where
    TryLockFn: FnOnce() -> TryLockFut,
    TryLockFut: Future<Output = Result<Option<L>, String>>,
    FetchFn: FnOnce() -> FetchFut,
    FetchFut: Future<Output = Result<Vec<LedgerMeterEvent>, String>>,
    MarkFn: FnOnce(Vec<(String, String)>) -> MarkFut,
    MarkFut: Future<Output = Result<(), String>>,
    ReleaseFn: FnOnce(L) -> ReleaseFut,
    ReleaseFut: Future<Output = ()>,
{
    let mut tenant_report = SyncPassReport::default();
    let _lock_permit = lock_sem
        .acquire()
        .await
        .expect("tenant lock semaphore should never be closed");

    let lock_handle = match try_acquire_lock().await {
        Ok(Some(handle)) => handle,
        Ok(None) => {
            tracing::debug!(
                tenant_id = %tenant_id,
                "skipping tenant meter sync; advisory lock held by another replica"
            );
            return tenant_report;
        }
        Err(err) => {
            tracing::warn!(
                tenant_id = %tenant_id,
                error = %err,
                "failed to acquire tenant meter sync advisory lock"
            );
            tenant_report.failed += 1;
            metrics.meter_sync_failed.fetch_add(1, Ordering::Relaxed);
            return tenant_report;
        }
    };

    match fetch_rows().await {
        Ok(rows) => {
            let mut event_tasks = JoinSet::new();
            for ev in rows {
                match build_stripe_usage_payload(&stripe_config, &stripe_customer_id, &ev) {
                    Ok(payload) => {
                        event_tasks.spawn(deliver_to_stripe(
                            Arc::clone(&stripe_client),
                            Arc::clone(&metrics),
                            Arc::clone(&stripe_sem),
                            retry_policy,
                            ev.tenant_id,
                            ev.idempotency_key,
                            payload,
                        ));
                    }
                    Err(err) => {
                        tracing::warn!(
                            tenant_id = %ev.tenant_id,
                            idempotency_key = %ev.idempotency_key,
                            error = %err,
                            "failed to build stripe usage payload"
                        );
                        tenant_report.failed += 1;
                        metrics.meter_sync_failed.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }

            let mut succeeded: Vec<(String, String)> = Vec::new();
            while let Some(joined) = event_tasks.join_next().await {
                match joined {
                    Ok(outcome) => {
                        tenant_report.retries += outcome.retries;
                        match outcome.result {
                            Ok(record_id) => {
                                succeeded.push((outcome.idempotency_key, record_id));
                            }
                            Err(()) => {
                                tenant_report.failed += 1;
                                metrics.meter_sync_failed.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                    Err(err) => {
                        tracing::error!(
                            tenant_id = %tenant_id,
                            error = %err,
                            "stripe meter delivery task failed unexpectedly"
                        );
                        tenant_report.failed += 1;
                        metrics.meter_sync_failed.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }

            if !succeeded.is_empty() {
                let count = succeeded.len() as u64;
                let mirror_pairs = succeeded.clone();
                match mark_synced_batch(succeeded).await {
                    Ok(()) => {
                        for (idempotency_key, record_id) in &mirror_pairs {
                            let _ = ledger.mark_meter_event_synced(
                                &tenant_id,
                                idempotency_key,
                                record_id,
                            );
                        }
                        tenant_report.flushed += count;
                        metrics
                            .meter_sync_flushed
                            .fetch_add(count, Ordering::Relaxed);
                    }
                    Err(err) => {
                        tracing::warn!(
                            tenant_id = %tenant_id,
                            event_count = count,
                            error = %err,
                            "failed to batch-persist stripe_usage_record_id in postgres"
                        );
                        tenant_report.failed += count;
                        metrics
                            .meter_sync_failed
                            .fetch_add(count, Ordering::Relaxed);
                    }
                }
            }
        }
        Err(err) => {
            tracing::warn!(
                tenant_id = %tenant_id,
                error = %err,
                "failed to fetch unsent billing_meter_events under RLS"
            );
            tenant_report.failed += 1;
            metrics.meter_sync_failed.fetch_add(1, Ordering::Relaxed);
        }
    }

    release_lock(lock_handle).await;
    tenant_report
}

/// Worker responsible for flushing unsent `billing_meter_events` to Stripe.
#[derive(Clone)]
pub struct MeterSyncWorker {
    pub pool: Option<PgPool>,
    pub ledger: Arc<BillingLedger>,
    pub stripe_config: StripeBillingConfig,
    pub stripe_client: Arc<dyn StripeApiClient>,
    pub metrics: Arc<MetricsRegistry>,
    pub retry_policy: RetryPolicy,
    pub batch_size: usize,
    pub max_concurrency: usize,
}

impl MeterSyncWorker {
    pub fn new(
        pool: Option<PgPool>,
        ledger: Arc<BillingLedger>,
        stripe_config: StripeBillingConfig,
        stripe_client: Arc<dyn StripeApiClient>,
        metrics: Arc<MetricsRegistry>,
    ) -> Self {
        Self {
            pool,
            ledger,
            stripe_config,
            stripe_client,
            metrics,
            retry_policy: RetryPolicy::default(),
            batch_size: 100,
            max_concurrency: DEFAULT_MAX_CONCURRENCY,
        }
    }

    pub fn with_retry_policy(mut self, retry_policy: RetryPolicy) -> Self {
        self.retry_policy = retry_policy;
        self
    }

    pub fn with_max_concurrency(mut self, max_concurrency: usize) -> Self {
        self.max_concurrency = max_concurrency.max(1);
        self
    }

    /// Execute one flush pass across all unsent meter events.
    pub async fn flush_once(&self) -> SyncPassReport {
        let mut report = SyncPassReport::default();
        let stripe_sem = Arc::new(Semaphore::new(self.max_concurrency.max(1)));

        // 1. When PostgreSQL is attached, discover tenants with unsent rows via the
        //    controlled SQL discovery function (survives pod restarts with empty memory),
        //    acquire a per-tenant PostgreSQL advisory lock (capped below `PgPool`
        //    `max_connections` so lock connections never starve queries), submit Stripe
        //    meter events concurrently up to `max_concurrency`, batch PostgreSQL sync
        //    updates into one `SET LOCAL app.tenant_id` transaction per tenant, and
        //    always release the advisory lock before each tenant task exits.
        if let Some(pool) = &self.pool {
            let (max_locked_tenants, max_db_ops) =
                compute_tenant_lock_concurrency(pool.options().get_max_connections());
            let lock_sem = Arc::new(Semaphore::new(max_locked_tenants));
            let db_sem = Arc::new(Semaphore::new(max_db_ops));
            let tenants_res = {
                let _db_permit = db_sem
                    .acquire()
                    .await
                    .expect("db semaphore should never be closed");
                billing_api::pg_discover_unsent_meter_tenants(pool, self.batch_size as i32).await
            };
            match tenants_res {
                Ok(tenants) => {
                    let mut tenant_tasks = JoinSet::new();
                    for (tenant_id, stripe_customer_id) in tenants {
                        let pool = pool.clone();
                        let ledger = Arc::clone(&self.ledger);
                        let stripe_config = self.stripe_config.clone();
                        let stripe_client = Arc::clone(&self.stripe_client);
                        let metrics = Arc::clone(&self.metrics);
                        let retry_policy = self.retry_policy;
                        let batch_size = self.batch_size;
                        let stripe_sem = Arc::clone(&stripe_sem);
                        let lock_sem = Arc::clone(&lock_sem);
                        let db_sem = Arc::clone(&db_sem);

                        tenant_tasks.spawn(async move {
                            let tenant_for_lock = tenant_id.clone();
                            let pool_for_lock = pool.clone();
                            let tenant_for_fetch = tenant_id.clone();
                            let pool_for_fetch = pool.clone();
                            let db_sem_for_fetch = Arc::clone(&db_sem);
                            let tenant_for_mark = tenant_id.clone();
                            let pool_for_mark = pool.clone();
                            let db_sem_for_mark = Arc::clone(&db_sem);
                            let tenant_for_unlock = tenant_id.clone();

                            flush_tenant_with_lock(
                                tenant_id,
                                stripe_customer_id,
                                ledger,
                                stripe_config,
                                stripe_client,
                                metrics,
                                retry_policy,
                                stripe_sem,
                                lock_sem,
                                move || {
                                    let pool = pool_for_lock.clone();
                                    let tenant = tenant_for_lock.clone();
                                    async move {
                                        billing_api::pg_try_acquire_tenant_sync_lock(&pool, &tenant)
                                            .await
                                            .map_err(|e| e.to_string())
                                    }
                                },
                                move || {
                                    let pool = pool_for_fetch.clone();
                                    let tenant = tenant_for_fetch.clone();
                                    let db_sem = Arc::clone(&db_sem_for_fetch);
                                    async move {
                                        let _db_permit = db_sem
                                            .acquire()
                                            .await
                                            .expect("db semaphore should never be closed");
                                        billing_api::pg_fetch_unsent_meter_events_for_tenant(
                                            &pool,
                                            &tenant,
                                            batch_size as i64,
                                        )
                                        .await
                                        .map_err(|e| e.to_string())
                                    }
                                },
                                move |succeeded: Vec<(String, String)>| {
                                    let pool = pool_for_mark.clone();
                                    let tenant = tenant_for_mark.clone();
                                    let db_sem = Arc::clone(&db_sem_for_mark);
                                    async move {
                                        let _db_permit = db_sem
                                            .acquire()
                                            .await
                                            .expect("db semaphore should never be closed");
                                        billing_api::pg_mark_meter_events_synced_batch(
                                            &pool, &tenant, &succeeded,
                                        )
                                        .await
                                        .map(|_| ())
                                        .map_err(|e| e.to_string())
                                    }
                                },
                                move |lock_conn| {
                                    let tenant = tenant_for_unlock.clone();
                                    async move {
                                        billing_api::pg_release_tenant_sync_lock(
                                            lock_conn, &tenant,
                                        )
                                        .await;
                                    }
                                },
                            )
                            .await
                        });
                    }

                    while let Some(joined) = tenant_tasks.join_next().await {
                        match joined {
                            Ok(tenant_report) => {
                                report.flushed += tenant_report.flushed;
                                report.skipped_no_account += tenant_report.skipped_no_account;
                                report.failed += tenant_report.failed;
                                report.retries += tenant_report.retries;
                            }
                            Err(err) => {
                                tracing::error!(
                                    error = %err,
                                    "tenant meter sync task failed unexpectedly"
                                );
                                report.failed += 1;
                                self.metrics
                                    .meter_sync_failed
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "failed to discover unsent meter tenants from PostgreSQL"
                    );
                    report.failed += 1;
                    self.metrics
                        .meter_sync_failed
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
            return report;
        }

        // 2. Fallback for in-memory single-node mode and unit tests without PostgreSQL.
        let mem_events = self.ledger.unsent_meter_events(self.batch_size);
        let mut event_tasks = JoinSet::new();
        for ev in mem_events {
            let Some(account) = self.ledger.get_account(&ev.tenant_id) else {
                report.skipped_no_account += 1;
                continue;
            };
            match build_stripe_usage_payload(&self.stripe_config, &account.stripe_customer_id, &ev)
            {
                Ok(payload) => {
                    event_tasks.spawn(deliver_to_stripe(
                        Arc::clone(&self.stripe_client),
                        Arc::clone(&self.metrics),
                        Arc::clone(&stripe_sem),
                        self.retry_policy,
                        ev.tenant_id,
                        ev.idempotency_key,
                        payload,
                    ));
                }
                Err(err) => {
                    tracing::warn!(
                        tenant_id = %ev.tenant_id,
                        idempotency_key = %ev.idempotency_key,
                        error = %err,
                        "failed to build stripe usage payload"
                    );
                    report.failed += 1;
                    self.metrics
                        .meter_sync_failed
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        while let Some(joined) = event_tasks.join_next().await {
            match joined {
                Ok(outcome) => {
                    report.retries += outcome.retries;
                    match outcome.result {
                        Ok(record_id) => {
                            if let Err(err) = self.ledger.mark_meter_event_synced(
                                &outcome.tenant_id,
                                &outcome.idempotency_key,
                                &record_id,
                            ) {
                                tracing::warn!(
                                    tenant_id = %outcome.tenant_id,
                                    idempotency_key = %outcome.idempotency_key,
                                    error = %err,
                                    "failed to mark meter event synced in ledger"
                                );
                                report.failed += 1;
                                self.metrics
                                    .meter_sync_failed
                                    .fetch_add(1, Ordering::Relaxed);
                            } else {
                                report.flushed += 1;
                                self.metrics
                                    .meter_sync_flushed
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        Err(()) => {
                            report.failed += 1;
                            self.metrics
                                .meter_sync_failed
                                .fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                Err(err) => {
                    tracing::error!(
                        error = %err,
                        "stripe meter delivery task failed unexpectedly"
                    );
                    report.failed += 1;
                    self.metrics
                        .meter_sync_failed
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        report
    }

    /// Spawn a background task that periodically flushes unsent meter events
    /// until `shutdown` receives `true`.
    pub fn spawn_background_loop(
        self,
        interval: Duration,
        mut shutdown: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        let report = self.flush_once().await;
                        if report.flushed > 0 || report.failed > 0 {
                            tracing::info!(
                                flushed = report.flushed,
                                failed = report.failed,
                                retries = report.retries,
                                skipped_no_account = report.skipped_no_account,
                                "completed billing meter sync pass"
                            );
                        }
                    }
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
        })
    }
}

/// Tenant-configured quota threshold alert rule.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuotaAlertRule {
    pub threshold_percent: u8,
    pub enabled: bool,
    pub channel: String,
    pub destination: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_triggered_cycle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_triggered_at: Option<DateTime<Utc>>,
}

/// Notification emitted when a tenant crosses a configured quota threshold for a cycle.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuotaAlertNotification {
    pub idempotency_key: String,
    pub tenant_id: String,
    pub cycle_key: String,
    pub threshold_percent: u8,
    pub current_units: u64,
    pub included_units: u64,
    pub usage_percent: u64,
    pub channel: String,
    pub destination: String,
    pub triggered_at: DateTime<Utc>,
}

/// Sink for quota threshold notifications (logging/webhook/email in production, mock in tests).
pub trait AlertNotifier: Send + Sync {
    fn notify(&self, notification: &QuotaAlertNotification);
}

/// Default notifier emitting structured audit log entries for quota alerts.
#[derive(Debug, Default)]
pub struct LoggingAlertNotifier;

impl AlertNotifier for LoggingAlertNotifier {
    fn notify(&self, notification: &QuotaAlertNotification) {
        tracing::warn!(
            idempotency_key = %notification.idempotency_key,
            tenant_id = %notification.tenant_id,
            cycle_key = %notification.cycle_key,
            threshold_percent = notification.threshold_percent,
            current_units = notification.current_units,
            included_units = notification.included_units,
            usage_percent = notification.usage_percent,
            channel = %notification.channel,
            destination = %notification.destination,
            "quota alert threshold crossed"
        );
    }
}

#[derive(Debug, Default)]
struct QuotaAlertStoreInner {
    rules: BTreeMap<String, Vec<QuotaAlertRule>>,
    deliveries: HashSet<String>,
}

/// Thread-safe in-memory mirror of `billing_quota_alerts` and `billing_quota_alert_deliveries`
/// used in single-node mode and deterministic tests.
#[derive(Debug, Default)]
pub struct QuotaAlertStore {
    inner: Mutex<QuotaAlertStoreInner>,
}

impl QuotaAlertStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get_rules(&self, tenant_id: &str) -> Vec<QuotaAlertRule> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.rules.get(tenant_id).cloned().unwrap_or_default()
    }

    pub fn set_rules(&self, tenant_id: &str, mut rules: Vec<QuotaAlertRule>) {
        rules.sort_by_key(|r| r.threshold_percent);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        // Preserve previous trigger timestamps for matching thresholds.
        if let Some(prev) = guard.rules.get(tenant_id) {
            for rule in &mut rules {
                if let Some(old) = prev
                    .iter()
                    .find(|p| p.threshold_percent == rule.threshold_percent)
                {
                    if rule.last_triggered_cycle.is_none() {
                        rule.last_triggered_cycle = old.last_triggered_cycle.clone();
                    }
                    if rule.last_triggered_at.is_none() {
                        rule.last_triggered_at = old.last_triggered_at;
                    }
                }
            }
        }
        guard.rules.insert(tenant_id.to_string(), rules);
    }

    pub fn list_tenants(&self) -> Vec<String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.rules.keys().cloned().collect()
    }

    /// Record a delivery idempotently. Returns `true` if newly triggered, `false` if already sent.
    pub fn record_delivery(
        &self,
        tenant_id: &str,
        cycle_key: &str,
        threshold_percent: u8,
        idempotency_key: &str,
        triggered_at: DateTime<Utc>,
    ) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.deliveries.insert(idempotency_key.to_string()) {
            return false;
        }
        if let Some(rules) = guard.rules.get_mut(tenant_id) {
            if let Some(rule) = rules
                .iter_mut()
                .find(|r| r.threshold_percent == threshold_percent)
            {
                rule.last_triggered_cycle = Some(cycle_key.to_string());
                rule.last_triggered_at = Some(triggered_at);
            }
        }
        true
    }
}

/// Compute UTC `[period_start, period_end)` and `YYYY-MM` cycle key for `now`.
pub fn current_cycle_window(now: DateTime<Utc>) -> (String, DateTime<Utc>, DateTime<Utc>) {
    let year = now.year();
    let month = now.month();
    let start = Utc
        .with_ymd_and_hms(year, month, 1, 0, 0, 0)
        .single()
        .unwrap_or(now);
    let (next_year, next_month) = if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    };
    let end = Utc
        .with_ymd_and_hms(next_year, next_month, 1, 0, 0, 0)
        .single()
        .unwrap_or(start + chrono::Duration::days(30));
    (format!("{year:04}-{month:02}"), start, end)
}

/// Summary of one quota alert evaluation pass.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AlertEvalReport {
    pub tenants_checked: u64,
    pub alerts_triggered: u64,
    pub alerts_skipped_idempotent: u64,
}

/// Background evaluator comparing cycle usage rollups against `CommercialPlan.included_units`
/// and emitting idempotent notifications when a tenant crosses configured thresholds.
#[derive(Clone)]
pub struct QuotaAlertEvaluator {
    pub pool: Option<PgPool>,
    pub ledger: Arc<BillingLedger>,
    pub plans: Vec<CommercialPlan>,
    pub alerts: Arc<QuotaAlertStore>,
    pub notifier: Arc<dyn AlertNotifier>,
    pub metrics: Arc<MetricsRegistry>,
}

impl QuotaAlertEvaluator {
    pub fn new(
        pool: Option<PgPool>,
        ledger: Arc<BillingLedger>,
        plans: Vec<CommercialPlan>,
        alerts: Arc<QuotaAlertStore>,
        notifier: Arc<dyn AlertNotifier>,
        metrics: Arc<MetricsRegistry>,
    ) -> Self {
        Self {
            pool,
            ledger,
            plans,
            alerts,
            notifier,
            metrics,
        }
    }

    /// Evaluate all tenants with configured quota alerts for the cycle containing `now`.
    pub async fn evaluate_at(&self, now: DateTime<Utc>) -> AlertEvalReport {
        let mut report = AlertEvalReport::default();
        let (cycle_key, period_start, period_end) = current_cycle_window(now);

        let mut tenant_ids: Vec<String> = self.alerts.list_tenants();
        for acc in self.ledger.list_accounts() {
            if !tenant_ids.contains(&acc.tenant_id) {
                tenant_ids.push(acc.tenant_id);
            }
        }

        for tenant_id in tenant_ids {
            let rules = if let Some(pool) = &self.pool {
                match billing_api::pg_get_quota_alerts(pool, &tenant_id).await {
                    Ok(rows) if !rows.is_empty() => rows
                        .into_iter()
                        .map(|r| QuotaAlertRule {
                            threshold_percent: r.threshold_percent,
                            enabled: r.enabled,
                            channel: r.channel,
                            destination: r.destination,
                            last_triggered_cycle: r.last_triggered_cycle,
                            last_triggered_at: r.last_triggered_at,
                        })
                        .collect(),
                    _ => self.alerts.get_rules(&tenant_id),
                }
            } else {
                self.alerts.get_rules(&tenant_id)
            };

            if rules.is_empty() {
                continue;
            }
            report.tenants_checked += 1;

            let account = if let Some(pool) = &self.pool {
                billing_api::pg_get_billing_account(pool, &tenant_id)
                    .await
                    .ok()
                    .flatten()
                    .or_else(|| self.ledger.get_account(&tenant_id))
            } else {
                self.ledger.get_account(&tenant_id)
            };
            let plan_tier = account
                .as_ref()
                .map(|a| a.plan_tier.as_str())
                .unwrap_or("starter");
            let included_units = self
                .plans
                .iter()
                .find(|p| p.plan_tier == plan_tier)
                .or_else(|| self.plans.first())
                .map(|p| p.included_units)
                .unwrap_or(10_000)
                .max(1);

            let current_units: u64 = if let Some(pool) = &self.pool {
                billing_api::pg_count_meter_events_in_window(
                    pool,
                    &tenant_id,
                    period_start,
                    period_end,
                )
                .await
                .unwrap_or_else(|_| {
                    self.ledger
                        .meter_events_in_window(&tenant_id, period_start, period_end)
                        .iter()
                        .map(|e| e.units)
                        .sum()
                })
            } else {
                self.ledger
                    .meter_events_in_window(&tenant_id, period_start, period_end)
                    .iter()
                    .map(|e| e.units)
                    .sum()
            };

            let usage_percent = current_units.saturating_mul(100) / included_units;

            for rule in rules.into_iter().filter(|r| r.enabled) {
                if usage_percent < u64::from(rule.threshold_percent) {
                    continue;
                }
                let idempotency_key =
                    format!("quota:{tenant_id}:{cycle_key}:{}", rule.threshold_percent);
                let first_time = if let Some(pool) = &self.pool {
                    match billing_api::pg_record_quota_alert_delivery(
                        pool,
                        &tenant_id,
                        &cycle_key,
                        rule.threshold_percent,
                        &rule.channel,
                        &rule.destination,
                        &idempotency_key,
                    )
                    .await
                    {
                        Ok(inserted) => {
                            if inserted {
                                let _ = self.alerts.record_delivery(
                                    &tenant_id,
                                    &cycle_key,
                                    rule.threshold_percent,
                                    &idempotency_key,
                                    now,
                                );
                            }
                            inserted
                        }
                        Err(err) => {
                            tracing::warn!(
                                tenant_id = %tenant_id,
                                error = %err,
                                "failed to record quota alert delivery in postgres"
                            );
                            false
                        }
                    }
                } else {
                    self.alerts.record_delivery(
                        &tenant_id,
                        &cycle_key,
                        rule.threshold_percent,
                        &idempotency_key,
                        now,
                    )
                };

                if first_time {
                    let notification = QuotaAlertNotification {
                        idempotency_key,
                        tenant_id: tenant_id.clone(),
                        cycle_key: cycle_key.clone(),
                        threshold_percent: rule.threshold_percent,
                        current_units,
                        included_units,
                        usage_percent,
                        channel: rule.channel,
                        destination: rule.destination,
                        triggered_at: now,
                    };
                    self.notifier.notify(&notification);
                    self.metrics
                        .quota_alerts_triggered
                        .fetch_add(1, Ordering::Relaxed);
                    report.alerts_triggered += 1;
                } else {
                    report.alerts_skipped_idempotent += 1;
                }
            }
        }

        report
    }

    pub async fn evaluate_once(&self) -> AlertEvalReport {
        self.evaluate_at(Utc::now()).await
    }

    pub fn spawn_background_loop(
        self,
        interval: Duration,
        mut shutdown: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        let report = self.evaluate_once().await;
                        if report.alerts_triggered > 0 {
                            tracing::info!(
                                tenants_checked = report.tenants_checked,
                                alerts_triggered = report.alerts_triggered,
                                "completed quota alert evaluation pass"
                            );
                        }
                    }
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::billing_api::{
        CreateCheckoutParams, StripeCheckoutSession, StripeCustomer, StripePortalSession,
    };
    use std::pin::Pin;
    use tokio::sync::Notify;

    struct TestStripeClient {
        should_fail: bool,
        started: Option<Arc<Notify>>,
        release: Option<Arc<Notify>>,
    }

    impl StripeApiClient for TestStripeClient {
        fn create_customer<'a>(
            &'a self,
            _tenant_id: &'a str,
        ) -> Pin<Box<dyn Future<Output = anyhow::Result<StripeCustomer>> + Send + 'a>> {
            Box::pin(async { unreachable!() })
        }

        fn create_checkout_session<'a>(
            &'a self,
            _params: CreateCheckoutParams,
        ) -> Pin<Box<dyn Future<Output = anyhow::Result<StripeCheckoutSession>> + Send + 'a>>
        {
            Box::pin(async { unreachable!() })
        }

        fn create_portal_session<'a>(
            &'a self,
            _customer_id: &'a str,
            _return_url: &'a str,
        ) -> Pin<Box<dyn Future<Output = anyhow::Result<StripePortalSession>> + Send + 'a>>
        {
            Box::pin(async { unreachable!() })
        }

        fn send_meter_event<'a>(
            &'a self,
            payload: &'a StripeUsagePayload,
        ) -> Pin<Box<dyn Future<Output = Result<String, StripeApiError>> + Send + 'a>> {
            let should_fail = self.should_fail;
            let started = self.started.clone();
            let release = self.release.clone();
            let idem = payload.identifier.clone();
            Box::pin(async move {
                if let Some(n) = started {
                    n.notify_one();
                }
                if let Some(r) = release {
                    r.notified().await;
                }
                if should_fail {
                    Err(StripeApiError {
                        status_code: Some(400),
                        message: "simulated stripe permanent error".into(),
                        retryable: false,
                    })
                } else {
                    Ok(format!("mtr_rec_{idem}"))
                }
            })
        }
    }

    fn test_stripe_config() -> StripeBillingConfig {
        StripeBillingConfig {
            stripe_account_id: "acct_test".into(),
            meter_event_name: "arkhe_verify_units".into(),
            webhook_secret: "whsec_test_1234567890".into(),
            currency: "USD".into(),
            unit_price_minor: 100,
            webhook_tolerance_seconds: 300,
            payment_links: BTreeMap::new(),
            customer_portal_url: None,
        }
    }

    fn sample_event(tenant_id: &str, idem: &str) -> LedgerMeterEvent {
        LedgerMeterEvent {
            tenant_id: tenant_id.into(),
            seat: "seat-1".into(),
            idempotency_key: idem.into(),
            receipt_id: "aa".repeat(32),
            overall: "PASS".into(),
            units: 1,
            recorded_at: Utc::now(),
            stripe_usage_record_id: None,
        }
    }

    #[test]
    fn compute_tenant_lock_concurrency_caps_below_pool_max_connections() {
        let (locked, db_ops) = compute_tenant_lock_concurrency(5);
        assert_eq!((locked, db_ops), (2, 2));
        assert!(locked + db_ops < 5);

        let (locked, db_ops) = compute_tenant_lock_concurrency(3);
        assert_eq!((locked, db_ops), (1, 1));
        assert!(locked + db_ops < 3);

        let (locked, db_ops) = compute_tenant_lock_concurrency(20);
        assert_eq!((locked, db_ops), (4, 2));
        assert!(locked + db_ops < 20);

        assert_eq!(compute_tenant_lock_concurrency(2), (1, 1));
    }

    #[tokio::test]
    async fn locked_tenant_is_skipped_by_second_worker_and_released_on_success() {
        let held_locks: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let ledger = Arc::new(BillingLedger::new());
        let metrics = Arc::new(MetricsRegistry::default());
        let stripe_sem = Arc::new(Semaphore::new(4));
        let lock_sem = Arc::new(Semaphore::new(2));

        let client1: Arc<dyn StripeApiClient> = Arc::new(TestStripeClient {
            should_fail: false,
            started: Some(Arc::clone(&started)),
            release: Some(Arc::clone(&release)),
        });

        let locks_w1 = Arc::clone(&held_locks);
        let locks_w1_rel = Arc::clone(&held_locks);
        let ledger_w1 = Arc::clone(&ledger);
        let metrics_w1 = Arc::clone(&metrics);
        let stripe_sem_w1 = Arc::clone(&stripe_sem);
        let lock_sem_w1 = Arc::clone(&lock_sem);

        let worker1 = tokio::spawn(async move {
            flush_tenant_with_lock(
                "tenant-a".into(),
                "cus_a".into(),
                ledger_w1,
                test_stripe_config(),
                client1,
                metrics_w1,
                RetryPolicy {
                    max_attempts: 1,
                    base_delay: Duration::from_millis(1),
                    max_delay: Duration::from_millis(1),
                },
                stripe_sem_w1,
                lock_sem_w1,
                move || async move {
                    let mut g = locks_w1.lock().unwrap();
                    if g.insert("tenant-a".into()) {
                        Ok(Some("tenant-a".to_string()))
                    } else {
                        Ok(None)
                    }
                },
                || async { Ok(vec![sample_event("tenant-a", "idem-1")]) },
                |_synced| async { Ok(()) },
                move |token| async move {
                    locks_w1_rel.lock().unwrap().remove(&token);
                },
            )
            .await
        });

        // Wait until worker 1 holds the lock and is inside Stripe delivery.
        started.notified().await;
        assert!(held_locks.lock().unwrap().contains("tenant-a"));

        // Worker 2 attempts to flush the same tenant and must skip it without fetching.
        let fetch_called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fetch_called_w2 = Arc::clone(&fetch_called);
        let locks_w2 = Arc::clone(&held_locks);
        let locks_w2_rel = Arc::clone(&held_locks);
        let client2: Arc<dyn StripeApiClient> = Arc::new(TestStripeClient {
            should_fail: false,
            started: None,
            release: None,
        });

        let report2 = flush_tenant_with_lock(
            "tenant-a".into(),
            "cus_a".into(),
            Arc::clone(&ledger),
            test_stripe_config(),
            client2,
            Arc::clone(&metrics),
            RetryPolicy::default(),
            Arc::clone(&stripe_sem),
            Arc::clone(&lock_sem),
            move || async move {
                let mut g = locks_w2.lock().unwrap();
                if g.insert("tenant-a".into()) {
                    Ok(Some("tenant-a".to_string()))
                } else {
                    Ok(None)
                }
            },
            move || async move {
                fetch_called_w2.store(true, Ordering::SeqCst);
                Ok(vec![sample_event("tenant-a", "idem-1")])
            },
            |_synced| async { Ok(()) },
            move |token| async move {
                locks_w2_rel.lock().unwrap().remove(&token);
            },
        )
        .await;

        assert_eq!(report2, SyncPassReport::default());
        assert!(!fetch_called.load(Ordering::SeqCst));

        // Let worker 1 complete; verify flushed == 1 and lock released.
        release.notify_one();
        let report1 = worker1.await.unwrap();
        assert_eq!(report1.flushed, 1);
        assert_eq!(report1.failed, 0);
        assert!(!held_locks.lock().unwrap().contains("tenant-a"));
    }

    #[tokio::test]
    async fn tenant_sync_lock_releases_on_stripe_delivery_error_and_fetch_error() {
        let held_locks: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
        let ledger = Arc::new(BillingLedger::new());
        let metrics = Arc::new(MetricsRegistry::default());
        let stripe_sem = Arc::new(Semaphore::new(4));
        let lock_sem = Arc::new(Semaphore::new(2));

        // 1. Stripe delivery fails -> lock must still release.
        let failing_client: Arc<dyn StripeApiClient> = Arc::new(TestStripeClient {
            should_fail: true,
            started: None,
            release: None,
        });
        let locks_a = Arc::clone(&held_locks);
        let locks_a_rel = Arc::clone(&held_locks);
        let report_stripe_err = flush_tenant_with_lock(
            "tenant-err".into(),
            "cus_err".into(),
            Arc::clone(&ledger),
            test_stripe_config(),
            failing_client,
            Arc::clone(&metrics),
            RetryPolicy {
                max_attempts: 1,
                base_delay: Duration::from_millis(1),
                max_delay: Duration::from_millis(1),
            },
            Arc::clone(&stripe_sem),
            Arc::clone(&lock_sem),
            move || async move {
                locks_a.lock().unwrap().insert("tenant-err".into());
                Ok(Some("tenant-err".to_string()))
            },
            || async { Ok(vec![sample_event("tenant-err", "idem-fail")]) },
            |_synced| async { Ok(()) },
            move |token| async move {
                locks_a_rel.lock().unwrap().remove(&token);
            },
        )
        .await;

        assert_eq!(report_stripe_err.flushed, 0);
        assert_eq!(report_stripe_err.failed, 1);
        assert!(
            !held_locks.lock().unwrap().contains("tenant-err"),
            "advisory lock must be released after Stripe delivery error"
        );

        // 2. Database fetch fails -> lock must still release.
        let ok_client: Arc<dyn StripeApiClient> = Arc::new(TestStripeClient {
            should_fail: false,
            started: None,
            release: None,
        });
        let locks_b = Arc::clone(&held_locks);
        let locks_b_rel = Arc::clone(&held_locks);
        let report_fetch_err = flush_tenant_with_lock(
            "tenant-err".into(),
            "cus_err".into(),
            Arc::clone(&ledger),
            test_stripe_config(),
            ok_client,
            Arc::clone(&metrics),
            RetryPolicy::default(),
            stripe_sem,
            lock_sem,
            move || async move {
                locks_b.lock().unwrap().insert("tenant-err".into());
                Ok(Some("tenant-err".to_string()))
            },
            || async { Err("simulated db fetch error".into()) },
            |_synced| async { Ok(()) },
            move |token| async move {
                locks_b_rel.lock().unwrap().remove(&token);
            },
        )
        .await;

        assert_eq!(report_fetch_err.failed, 1);
        assert!(
            !held_locks.lock().unwrap().contains("tenant-err"),
            "advisory lock must be released after DB fetch error"
        );
    }
}
