//! Background reconciliation and metering worker that discovers unsent
//! `billing_meter_events` rows from PostgreSQL via `arkhe_discover_unsent_meter_tenants`
//! (and in-memory `BillingLedger` for single-node/tests) and flushes them to
//! Stripe Meter Events using `arkhe_platform::build_stripe_usage_payload` with
//! exponential retry backoff.

use crate::billing_api::{self, StripeApiClient, StripeApiError};
use crate::cloud::MetricsRegistry;
use arkhe_platform::{
    build_stripe_usage_payload, BillingLedger, CommercialPlan, StripeBillingConfig,
    StripeUsagePayload,
};
use chrono::{DateTime, Datelike, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use std::collections::{BTreeMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;

/// Default upper bound on concurrent in-flight Stripe meter event API calls.
pub const DEFAULT_MAX_CONCURRENCY: usize = 16;

/// Default tenant sync lease duration (must exceed maximum `RetryPolicy` window).
pub const DEFAULT_LEASE_DURATION: Duration = Duration::from_secs(60);

/// Cap concurrent database operations to protect the 5-connection `PgPool`.
pub const MAX_CONCURRENT_DB_OPS: usize = 2;

/// Default maximum number of tenants discovered per quota alert evaluation pass from PostgreSQL.
pub const DEFAULT_ALERT_DISCOVERY_LIMIT: i32 = 1_000;

static WORKER_INSTANCE_COUNTER: AtomicU64 = AtomicU64::new(1);

fn default_worker_id() -> String {
    let host = std::env::var("HOSTNAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("pid-{}", std::process::id()));
    let seq = WORKER_INSTANCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{host}-worker-{seq}")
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

    /// Maximum cumulative backoff sleep window across all retries for a single event.
    pub fn max_retry_window(&self) -> Duration {
        let retries = self.max_attempts.saturating_sub(1);
        let mut total = Duration::ZERO;
        for attempt in 0..retries {
            total = total.saturating_add(self.delay_for_attempt(attempt));
        }
        total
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
    pub worker_id: String,
    pub lease_duration: Duration,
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
            worker_id: default_worker_id(),
            lease_duration: DEFAULT_LEASE_DURATION,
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

    pub fn with_worker_id(mut self, worker_id: impl Into<String>) -> Self {
        self.worker_id = worker_id.into();
        self
    }

    pub fn with_lease_duration(mut self, lease_duration: Duration) -> Self {
        self.lease_duration = lease_duration;
        self
    }

    /// Returns a lease duration guaranteed to exceed `retry_policy.max_retry_window()`
    /// so healthy workers never lose their tenant lease mid-retry.
    pub fn effective_lease_duration(&self) -> Duration {
        let min_safe = self
            .retry_policy
            .max_retry_window()
            .saturating_add(Duration::from_millis(250));
        self.lease_duration.max(min_safe)
    }

    /// Execute one flush pass across all unsent meter events.
    pub async fn flush_once(&self) -> SyncPassReport {
        let mut report = SyncPassReport::default();
        let stripe_sem = Arc::new(Semaphore::new(self.max_concurrency.max(1)));

        // 1. When PostgreSQL is attached, atomically claim tenants with unsent rows via
        //    `arkhe_claim_unsent_meter_tenants` (`FOR UPDATE SKIP LOCKED`) in a short transaction,
        //    release the DB connection before calling Stripe, batch-mark synced rows in a final
        //    short transaction, and release each tenant's lease.
        if let Some(pool) = &self.pool {
            let db_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_DB_OPS));
            let lease_duration = self.effective_lease_duration();
            let tenants_res = {
                let _db_permit = db_sem
                    .acquire()
                    .await
                    .expect("db semaphore should never be closed");
                billing_api::pg_claim_unsent_meter_tenants(
                    pool,
                    &self.worker_id,
                    lease_duration,
                    self.batch_size as i32,
                )
                .await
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
                        let worker_id = self.worker_id.clone();
                        let stripe_sem = Arc::clone(&stripe_sem);
                        let db_sem = Arc::clone(&db_sem);

                        tenant_tasks.spawn(async move {
                            let mut tenant_report = SyncPassReport::default();
                            let rows_res = {
                                let _db_permit = db_sem
                                    .acquire()
                                    .await
                                    .expect("db semaphore should never be closed");
                                billing_api::pg_fetch_unsent_meter_events_for_tenant(
                                    &pool,
                                    &tenant_id,
                                    batch_size as i64,
                                )
                                .await
                            };
                            let rows = match rows_res {
                                Ok(rows) => rows,
                                Err(err) => {
                                    tracing::warn!(
                                        tenant_id = %tenant_id,
                                        error = %err,
                                        "failed to fetch unsent billing_meter_events under RLS"
                                    );
                                    tenant_report.failed += 1;
                                    metrics.meter_sync_failed.fetch_add(1, Ordering::Relaxed);
                                    let _db_permit = db_sem
                                        .acquire()
                                        .await
                                        .expect("db semaphore should never be closed");
                                    let _ = billing_api::pg_release_meter_tenant_lease(
                                        &pool,
                                        &tenant_id,
                                        &worker_id,
                                    )
                                    .await;
                                    return tenant_report;
                                }
                            };

                            let mut event_tasks = JoinSet::new();
                            for ev in rows {
                                match build_stripe_usage_payload(
                                    &stripe_config,
                                    &stripe_customer_id,
                                    &ev,
                                ) {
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
                                                metrics
                                                    .meter_sync_failed
                                                    .fetch_add(1, Ordering::Relaxed);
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
                                let batch_res = {
                                    let _db_permit = db_sem
                                        .acquire()
                                        .await
                                        .expect("db semaphore should never be closed");
                                    billing_api::pg_mark_meter_events_synced_batch(
                                        &pool,
                                        &tenant_id,
                                        &succeeded,
                                    )
                                    .await
                                };
                                match batch_res {
                                    Ok(_) => {
                                        for (idempotency_key, record_id) in &succeeded {
                                            let _ = ledger.mark_meter_event_synced(
                                                &tenant_id,
                                                idempotency_key,
                                                record_id,
                                            );
                                        }
                                        let count = succeeded.len() as u64;
                                        tenant_report.flushed += count;
                                        metrics
                                            .meter_sync_flushed
                                            .fetch_add(count, Ordering::Relaxed);
                                    }
                                    Err(err) => {
                                        let count = succeeded.len() as u64;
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

                            {
                                let _db_permit = db_sem
                                    .acquire()
                                    .await
                                    .expect("db semaphore should never be closed");
                                if let Err(err) = billing_api::pg_release_meter_tenant_lease(
                                    &pool,
                                    &tenant_id,
                                    &worker_id,
                                )
                                .await
                                {
                                    tracing::warn!(
                                        tenant_id = %tenant_id,
                                        worker_id = %worker_id,
                                        error = %err,
                                        "failed to release tenant meter sync lease; will expire automatically"
                                    );
                                }
                            }

                            tenant_report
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
                        "failed to claim unsent meter tenants from PostgreSQL"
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

/// Terminal or retryable error emitted when delivering a quota alert notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertDeliveryError {
    pub message: String,
    pub retryable: bool,
    pub status_code: Option<u16>,
}

impl std::fmt::Display for AlertDeliveryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(code) = self.status_code {
            write!(f, "alert delivery failed (HTTP {code}): {}", self.message)
        } else {
            write!(f, "alert delivery failed: {}", self.message)
        }
    }
}

impl std::error::Error for AlertDeliveryError {}

/// Sink for quota threshold notifications (HTTP webhook/email relay in production, mock/log in tests).
pub trait AlertNotifier: Send + Sync {
    fn notify<'a>(
        &'a self,
        notification: &'a QuotaAlertNotification,
    ) -> Pin<Box<dyn Future<Output = Result<(), AlertDeliveryError>> + Send + 'a>>;
}

/// Local-dev/test notifier emitting structured audit log entries for quota alerts.
#[derive(Debug, Default)]
pub struct LoggingAlertNotifier;

impl AlertNotifier for LoggingAlertNotifier {
    fn notify<'a>(
        &'a self,
        notification: &'a QuotaAlertNotification,
    ) -> Pin<Box<dyn Future<Output = Result<(), AlertDeliveryError>> + Send + 'a>> {
        Box::pin(async move {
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
            Ok(())
        })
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

        if let Some(pool) = &self.pool {
            match billing_api::pg_list_quota_alert_tenants(pool, DEFAULT_ALERT_DISCOVERY_LIMIT)
                .await
            {
                Ok(pg_tenants) => {
                    let mut seen: HashSet<String> = tenant_ids.iter().cloned().collect();
                    for tid in pg_tenants {
                        if seen.insert(tid.clone()) {
                            tenant_ids.push(tid);
                        }
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "failed to discover quota alert tenants from postgres; using local in-memory tenants"
                    );
                }
            }
            if tenant_ids.is_empty() {
                return report;
            }
            let db_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_DB_OPS));
            let mut tasks = JoinSet::new();
            for tenant_id in tenant_ids {
                let pool = pool.clone();
                let ledger = Arc::clone(&self.ledger);
                let plans = self.plans.clone();
                let alerts = Arc::clone(&self.alerts);
                let notifier = Arc::clone(&self.notifier);
                let metrics = Arc::clone(&self.metrics);
                let cycle_key = cycle_key.clone();
                let db_sem = Arc::clone(&db_sem);

                tasks.spawn(async move {
                    let mut tenant_report = AlertEvalReport::default();

                    let ctx_res = {
                        let _db_permit = db_sem
                            .acquire()
                            .await
                            .expect("db semaphore should never be closed");
                        billing_api::pg_load_tenant_quota_context(
                            &pool,
                            &tenant_id,
                            period_start,
                            period_end,
                        )
                        .await
                    };

                    let (rules, account, current_units) = match ctx_res {
                        Ok(ctx) => {
                            let rules = if !ctx.rules.is_empty() {
                                ctx.rules
                                    .into_iter()
                                    .map(|r| QuotaAlertRule {
                                        threshold_percent: r.threshold_percent,
                                        enabled: r.enabled,
                                        channel: r.channel,
                                        destination: r.destination,
                                        last_triggered_cycle: r.last_triggered_cycle,
                                        last_triggered_at: r.last_triggered_at,
                                    })
                                    .collect()
                            } else {
                                alerts.get_rules(&tenant_id)
                            };
                            let account = ctx.account.or_else(|| ledger.get_account(&tenant_id));
                            (rules, account, ctx.current_units)
                        }
                        Err(err) => {
                            tracing::warn!(
                                tenant_id = %tenant_id,
                                error = %err,
                                "failed to load tenant quota context from postgres; falling back to in-memory state"
                            );
                            let rules = alerts.get_rules(&tenant_id);
                            let account = ledger.get_account(&tenant_id);
                            let current_units: u64 = ledger
                                .meter_events_in_window(&tenant_id, period_start, period_end)
                                .iter()
                                .map(|e| e.units)
                                .sum();
                            (rules, account, current_units)
                        }
                    };

                    if rules.is_empty() {
                        return tenant_report;
                    }
                    tenant_report.tenants_checked = 1;

                    let plan_tier = account
                        .as_ref()
                        .map(|a| a.plan_tier.as_str())
                        .unwrap_or("starter");
                    let included_units = plans
                        .iter()
                        .find(|p| p.plan_tier == plan_tier)
                        .or_else(|| plans.first())
                        .map(|p| p.included_units)
                        .unwrap_or(10_000)
                        .max(1);

                    let usage_percent = current_units.saturating_mul(100) / included_units;

                    let crossed: Vec<(QuotaAlertRule, String)> = rules
                        .into_iter()
                        .filter(|r| r.enabled && usage_percent >= u64::from(r.threshold_percent))
                        .map(|r| {
                            let idempotency_key = format!(
                                "quota:{tenant_id}:{cycle_key}:{}",
                                r.threshold_percent
                            );
                            (r, idempotency_key)
                        })
                        .collect();

                    if crossed.is_empty() {
                        return tenant_report;
                    }

                    let candidates: Vec<billing_api::QuotaAlertDeliveryCandidate> = crossed
                        .iter()
                        .map(|(rule, key)| billing_api::QuotaAlertDeliveryCandidate {
                            threshold_percent: rule.threshold_percent,
                            channel: rule.channel.clone(),
                            destination: rule.destination.clone(),
                            idempotency_key: key.clone(),
                        })
                        .collect();

                    let delivery_res = {
                        let _db_permit = db_sem
                            .acquire()
                            .await
                            .expect("db semaphore should never be closed");
                        billing_api::pg_record_tenant_quota_alert_deliveries(
                            &pool,
                            &tenant_id,
                            &cycle_key,
                            &candidates,
                        )
                        .await
                    };

                    match delivery_res {
                        Ok(inserted_flags) => {
                            for ((rule, idempotency_key), first_time) in
                                crossed.into_iter().zip(inserted_flags)
                            {
                                if first_time {
                                    let _ = alerts.record_delivery(
                                        &tenant_id,
                                        &cycle_key,
                                        rule.threshold_percent,
                                        &idempotency_key,
                                        now,
                                    );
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
                                    match notifier.notify(&notification).await {
                                        Ok(()) => {
                                            metrics
                                                .quota_alerts_triggered
                                                .fetch_add(1, Ordering::Relaxed);
                                            tenant_report.alerts_triggered += 1;
                                        }
                                        Err(err) => {
                                            tracing::error!(
                                                tenant_id = %tenant_id,
                                                idempotency_key = %notification.idempotency_key,
                                                channel = %notification.channel,
                                                error = %err,
                                                "quota alert notification delivery failed"
                                            );
                                        }
                                    }
                                } else {
                                    tenant_report.alerts_skipped_idempotent += 1;
                                }
                            }
                        }
                        Err(err) => {
                            tracing::warn!(
                                tenant_id = %tenant_id,
                                error = %err,
                                "failed to record quota alert deliveries in postgres"
                            );
                            tenant_report.alerts_skipped_idempotent += crossed.len() as u64;
                        }
                    }

                    tenant_report
                });
            }

            while let Some(res) = tasks.join_next().await {
                if let Ok(tenant_report) = res {
                    report.tenants_checked += tenant_report.tenants_checked;
                    report.alerts_triggered += tenant_report.alerts_triggered;
                    report.alerts_skipped_idempotent += tenant_report.alerts_skipped_idempotent;
                }
            }

            return report;
        }

        for tenant_id in tenant_ids {
            let rules = self.alerts.get_rules(&tenant_id);
            if rules.is_empty() {
                continue;
            }
            report.tenants_checked += 1;

            let account = self.ledger.get_account(&tenant_id);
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

            let current_units: u64 = self
                .ledger
                .meter_events_in_window(&tenant_id, period_start, period_end)
                .iter()
                .map(|e| e.units)
                .sum();

            let usage_percent = current_units.saturating_mul(100) / included_units;

            for rule in rules.into_iter().filter(|r| r.enabled) {
                if usage_percent < u64::from(rule.threshold_percent) {
                    continue;
                }
                let idempotency_key =
                    format!("quota:{tenant_id}:{cycle_key}:{}", rule.threshold_percent);
                let first_time = self.alerts.record_delivery(
                    &tenant_id,
                    &cycle_key,
                    rule.threshold_percent,
                    &idempotency_key,
                    now,
                );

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
                    match self.notifier.notify(&notification).await {
                        Ok(()) => {
                            self.metrics
                                .quota_alerts_triggered
                                .fetch_add(1, Ordering::Relaxed);
                            report.alerts_triggered += 1;
                        }
                        Err(err) => {
                            tracing::error!(
                                tenant_id = %tenant_id,
                                idempotency_key = %notification.idempotency_key,
                                channel = %notification.channel,
                                error = %err,
                                "quota alert notification delivery failed"
                            );
                        }
                    }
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
