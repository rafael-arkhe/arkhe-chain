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
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::collections::{BTreeMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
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

/// Default maximum number of tenants discovered from PostgreSQL per quota alert evaluation pass.
pub const DEFAULT_QUOTA_ALERT_DISCOVERY_LIMIT: i32 = 1000;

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
        let mem_events = match self.ledger.unsent_meter_events(self.batch_size) {
            Ok(events) => events,
            Err(err) => {
                tracing::error!(
                    error = %err,
                    "failed to read unsent meter events from billing ledger (fail-closed)"
                );
                report.failed += 1;
                self.metrics
                    .meter_sync_failed
                    .fetch_add(1, Ordering::Relaxed);
                return report;
            }
        };
        let mut event_tasks = JoinSet::new();
        for ev in mem_events {
            let account = match self.ledger.get_account(&ev.tenant_id) {
                Ok(Some(account)) => account,
                Ok(None) => {
                    report.skipped_no_account += 1;
                    continue;
                }
                Err(err) => {
                    tracing::error!(
                        tenant_id = %ev.tenant_id,
                        idempotency_key = %ev.idempotency_key,
                        error = %err,
                        "failed to read tenant account from billing ledger (fail-closed)"
                    );
                    report.failed += 1;
                    self.metrics
                        .meter_sync_failed
                        .fetch_add(1, Ordering::Relaxed);
                    continue;
                }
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

/// Error returned when delivering a quota alert notification fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertDeliveryError {
    pub message: String,
    pub retryable: bool,
}

impl AlertDeliveryError {
    pub fn permanent(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            retryable: false,
        }
    }

    pub fn retryable(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            retryable: true,
        }
    }
}

impl std::fmt::Display for AlertDeliveryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for AlertDeliveryError {}

/// Sink for quota threshold notifications (webhook/email relay in production, mock in tests).
pub trait AlertNotifier: Send + Sync {
    fn notify<'a>(
        &'a self,
        notification: &'a QuotaAlertNotification,
    ) -> Pin<Box<dyn Future<Output = Result<(), AlertDeliveryError>> + Send + 'a>>;
}

/// Local-development and test notifier emitting structured audit log entries for quota alerts.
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

/// Default per-attempt HTTP timeout for outbound quota alert webhooks.
pub const DEFAULT_ALERT_WEBHOOK_TIMEOUT: Duration = Duration::from_secs(10);

/// Returns `true` when `ip` belongs to a loopback, private, link-local,
/// multicast, metadata, CGNAT, or otherwise non-public address range that must
/// be blocked for outbound SSRF defense.
pub fn is_forbidden_alert_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_documentation()
                || a == 0
                || (a == 100 && (64..=127).contains(&b))
                || (a == 198 && (b == 18 || b == 19))
                || a >= 240
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_forbidden_alert_ip(IpAddr::V4(v4));
            }
            let seg0 = v6.segments()[0];
            let seg1 = v6.segments()[1];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00 // Unique local (fc00::/7, incl. AWS IMDSv2 IPv6 fd00:ec2::254)
                || (seg0 & 0xffc0) == 0xfe80 // Link-local (fe80::/10)
                || (seg0 & 0xffc0) == 0xfec0 // Deprecated site-local (fec0::/10)
                || (seg0 == 0x2001 && seg1 == 0x0db8) // Documentation (2001:db8::/32)
        }
    }
}

/// Statically validate a webhook destination URL before persisting or dispatching.
/// Rejects non-HTTP(S) schemes, embedded credentials, literal private/loopback/metadata
/// IPs, and reserved local/metadata hostnames.
pub fn validate_webhook_url_static(raw: &str) -> Result<reqwest::Url, &'static str> {
    let dest = raw.trim();
    let parsed = reqwest::Url::parse(dest)
        .map_err(|_| "valid http(s) URL destination is required for webhook alerts")?;
    if !matches!(parsed.scheme(), "https" | "http") || !parsed.origin().is_tuple() {
        return Err("webhook destination must use https or http with a valid host");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("webhook destination must not embed credentials");
    }
    let raw_host = parsed
        .host_str()
        .ok_or("webhook destination must include a valid host")?;
    let host_unbracketed = raw_host.trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = host_unbracketed.parse::<IpAddr>() {
        if is_forbidden_alert_ip(ip) {
            return Err(
                "webhook destination must not target loopback, private, link-local, or metadata IPs",
            );
        }
    } else {
        let host = host_unbracketed.trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty()
            || host == "localhost"
            || host.ends_with(".localhost")
            || host.ends_with(".local")
            || host.ends_with(".internal")
            || host == "metadata"
            || host == "instance-data"
            || host == "metadata.google.internal"
        {
            return Err(
                "webhook destination must not target loopback, private, link-local, or metadata hosts",
            );
        }
    }
    Ok(parsed)
}

fn hmac_sha256_hex(secret: &[u8], message: &[u8]) -> String {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if secret.len() > BLOCK_SIZE {
        let digest = Sha256::digest(secret);
        key_block[..digest.len()].copy_from_slice(&digest);
    } else {
        key_block[..secret.len()].copy_from_slice(secret);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    hex::encode(outer.finalize())
}

/// Production asynchronous quota alert notifier dispatching JSON payloads over
/// HTTP with post-DNS SSRF validation, bounded exponential retries (`RetryPolicy`),
/// optional HMAC-SHA256 webhook signing, and optional email relay forwarding
/// (`ARKHE_ALERT_EMAIL_RELAY_URL`).
#[derive(Debug, Clone)]
pub struct HttpWebhookAlertNotifier {
    retry_policy: RetryPolicy,
    timeout: Duration,
    email_relay_url: Option<String>,
    signing_secret: Option<String>,
    allow_private_addrs_for_testing: bool,
}

impl Default for HttpWebhookAlertNotifier {
    fn default() -> Self {
        Self::new(RetryPolicy::default())
    }
}

impl HttpWebhookAlertNotifier {
    pub fn new(retry_policy: RetryPolicy) -> Self {
        Self {
            retry_policy,
            timeout: DEFAULT_ALERT_WEBHOOK_TIMEOUT,
            email_relay_url: None,
            signing_secret: None,
            allow_private_addrs_for_testing: false,
        }
    }

    pub fn from_env() -> Self {
        let email_relay_url = std::env::var("ARKHE_ALERT_EMAIL_RELAY_URL")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        let signing_secret = std::env::var("ARKHE_ALERT_WEBHOOK_SECRET")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        Self::default()
            .with_email_relay_url(email_relay_url)
            .with_signing_secret(signing_secret)
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_email_relay_url(mut self, url: Option<String>) -> Self {
        self.email_relay_url = url.map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        self
    }

    pub fn with_signing_secret(mut self, secret: Option<String>) -> Self {
        self.signing_secret = secret
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        self
    }

    /// Test-only escape hatch allowing loopback/private destinations (e.g. local
    /// Axum mock servers in integration tests). Production code must keep this `false`.
    pub fn with_allow_private_addrs_for_testing(mut self, allow: bool) -> Self {
        self.allow_private_addrs_for_testing = allow;
        self
    }

    async fn resolve_and_validate_target(
        &self,
        raw_url: &str,
    ) -> Result<(reqwest::Url, String, Vec<SocketAddr>), AlertDeliveryError> {
        let parsed = if self.allow_private_addrs_for_testing {
            let u = reqwest::Url::parse(raw_url.trim()).map_err(|err| {
                AlertDeliveryError::permanent(format!("invalid alert URL: {err}"))
            })?;
            if !matches!(u.scheme(), "https" | "http") || !u.origin().is_tuple() {
                return Err(AlertDeliveryError::permanent(
                    "alert destination must use http or https with a valid host",
                ));
            }
            u
        } else {
            validate_webhook_url_static(raw_url).map_err(AlertDeliveryError::permanent)?
        };

        let host_str = parsed
            .host_str()
            .ok_or_else(|| AlertDeliveryError::permanent("alert URL missing host"))?
            .trim_matches(|c| c == '[' || c == ']')
            .to_string();
        let port = parsed
            .port_or_known_default()
            .ok_or_else(|| AlertDeliveryError::permanent("alert URL missing port"))?;

        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host_str.as_str(), port))
            .await
            .map_err(|err| {
                AlertDeliveryError::retryable(format!(
                    "DNS resolution failed for alert destination host '{host_str}': {err}"
                ))
            })?
            .collect();

        if addrs.is_empty() {
            return Err(AlertDeliveryError::retryable(format!(
                "DNS resolution returned no addresses for alert destination host '{host_str}'"
            )));
        }

        if !self.allow_private_addrs_for_testing {
            for addr in &addrs {
                if is_forbidden_alert_ip(addr.ip()) {
                    return Err(AlertDeliveryError::permanent(format!(
                        "SSRF blocked: alert destination host '{host_str}' resolved to forbidden IP {}",
                        addr.ip()
                    )));
                }
            }
        }

        Ok((parsed, host_str, addrs))
    }

    async fn deliver_once(
        &self,
        target_url: &str,
        notification: &QuotaAlertNotification,
        body: &[u8],
    ) -> Result<(), AlertDeliveryError> {
        let (parsed, host_str, validated_addrs) =
            self.resolve_and_validate_target(target_url).await?;

        let client = arkhe_core::egress::hardened_http_client_builder(
            self.timeout,
            self.timeout,
            self.allow_private_addrs_for_testing,
        )
        .resolve_to_addrs(&host_str, &validated_addrs)
        .build()
        .map_err(|err| {
            AlertDeliveryError::retryable(format!("failed to construct HTTP client: {err}"))
        })?;

        let timestamp = Utc::now().timestamp();
        let mut req = client
            .post(parsed)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header("X-Arkhe-Event", "quota.threshold_crossed")
            .header("X-Arkhe-Idempotency-Key", &notification.idempotency_key)
            .header("X-Arkhe-Timestamp", timestamp.to_string())
            .body(body.to_vec());

        if let Some(secret) = &self.signing_secret {
            let mut signed_payload = format!("{timestamp}.").into_bytes();
            signed_payload.extend_from_slice(body);
            let sig = hmac_sha256_hex(secret.as_bytes(), &signed_payload);
            req = req.header("X-Arkhe-Signature", format!("t={timestamp},v1={sig}"));
        }

        req = arkhe_telemetry::apply_w3c_trace_headers(
            req,
            |_, _| false,
            |req, name, value| req.header(name, value),
        );

        let resp = req.send().await.map_err(|err| {
            AlertDeliveryError::retryable(format!("alert HTTP request failed: {err}"))
        })?;

        let status = resp.status();
        if status.is_success() {
            Ok(())
        } else if status.is_server_error()
            || status == reqwest::StatusCode::TOO_MANY_REQUESTS
            || status == reqwest::StatusCode::REQUEST_TIMEOUT
        {
            Err(AlertDeliveryError::retryable(format!(
                "alert endpoint returned transient HTTP {}",
                status.as_u16()
            )))
        } else {
            Err(AlertDeliveryError::permanent(format!(
                "alert endpoint rejected delivery with HTTP {}",
                status.as_u16()
            )))
        }
    }
}

impl AlertNotifier for HttpWebhookAlertNotifier {
    fn notify<'a>(
        &'a self,
        notification: &'a QuotaAlertNotification,
    ) -> Pin<Box<dyn Future<Output = Result<(), AlertDeliveryError>> + Send + 'a>> {
        Box::pin(async move {
            let target_url = match notification.channel.as_str() {
                "webhook" => notification.destination.as_str(),
                "email" => match self.email_relay_url.as_deref() {
                    Some(relay) => relay,
                    None => {
                        return Err(AlertDeliveryError::permanent(
                            "email alert channel is not configured (ARKHE_ALERT_EMAIL_RELAY_URL is unset)",
                        ));
                    }
                },
                other => {
                    return Err(AlertDeliveryError::permanent(format!(
                        "unsupported alert channel '{other}'"
                    )));
                }
            };

            let body = serde_json::to_vec(notification).map_err(|err| {
                AlertDeliveryError::permanent(format!(
                    "failed to serialize quota alert payload: {err}"
                ))
            })?;

            let max_attempts = self.retry_policy.max_attempts.max(1);
            let mut attempt = 0u32;
            loop {
                match self.deliver_once(target_url, notification, &body).await {
                    Ok(()) => return Ok(()),
                    Err(err) => {
                        if !err.retryable || attempt + 1 >= max_attempts {
                            return Err(err);
                        }
                        let delay = self.retry_policy.delay_for_attempt(attempt);
                        tracing::warn!(
                            idempotency_key = %notification.idempotency_key,
                            tenant_id = %notification.tenant_id,
                            channel = %notification.channel,
                            attempt = attempt + 1,
                            max_attempts,
                            delay_ms = delay.as_millis() as u64,
                            error = %err,
                            "transient quota alert delivery failure; retrying"
                        );
                        tokio::time::sleep(delay).await;
                        attempt += 1;
                    }
                }
            }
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
    pub alerts_failed: u64,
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

        let mut seen = std::collections::HashSet::new();
        let mut tenant_ids: Vec<String> = Vec::new();
        if let Some(pool) = &self.pool {
            match billing_api::pg_list_quota_alert_tenants(
                pool,
                DEFAULT_QUOTA_ALERT_DISCOVERY_LIMIT,
            )
            .await
            {
                Ok(pg_tenants) => {
                    for tid in pg_tenants {
                        if seen.insert(tid.clone()) {
                            tenant_ids.push(tid);
                        }
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "failed to discover quota alert tenants in postgres; falling back to in-memory stores"
                    );
                }
            }
        }
        for tid in self.alerts.list_tenants() {
            if seen.insert(tid.clone()) {
                tenant_ids.push(tid);
            }
        }
        match self.ledger.list_accounts() {
            Ok(accounts) => {
                for acc in accounts {
                    if seen.insert(acc.tenant_id.clone()) {
                        tenant_ids.push(acc.tenant_id);
                    }
                }
            }
            Err(err) => {
                tracing::error!(
                    error = %err,
                    "failed to list accounts from billing ledger (fail-closed)"
                );
                report.alerts_failed += 1;
                if self.pool.is_none() {
                    return report;
                }
            }
        }

        if tenant_ids.is_empty() {
            return report;
        }

        // Batch-read enabled alert rules, plan tiers, and cycle usage totals in
        // O(ceil(T / B)) queries via `arkhe_batch_eval_quota_alerts`.
        let batch_by_tenant: Option<
            std::collections::HashMap<String, Vec<billing_api::BatchQuotaAlertEvalRow>>,
        > = if let Some(pool) = &self.pool {
            match billing_api::pg_batch_eval_quota_alerts(
                pool,
                &tenant_ids,
                period_start,
                period_end,
            )
            .await
            {
                Ok(rows) => {
                    let mut grouped: std::collections::HashMap<
                        String,
                        Vec<billing_api::BatchQuotaAlertEvalRow>,
                    > = std::collections::HashMap::new();
                    for row in rows {
                        grouped.entry(row.tenant_id.clone()).or_default().push(row);
                    }
                    Some(grouped)
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        tenant_count = tenant_ids.len(),
                        "failed to batch-evaluate quota alerts in postgres; falling back to in-memory stores"
                    );
                    None
                }
            }
        } else {
            None
        };

        for tenant_id in tenant_ids {
            let (rules, plan_tier_opt, current_units) = if let Some(batch_map) = &batch_by_tenant {
                if let Some(rows) = batch_map.get(&tenant_id) {
                    let plan_tier = match rows.first().and_then(|r| r.plan_tier.clone()) {
                        Some(tier) => Some(tier),
                        None => match self.ledger.get_account(&tenant_id) {
                            Ok(acc) => acc.map(|a| a.plan_tier),
                            Err(err) => {
                                tracing::error!(
                                    tenant_id = %tenant_id,
                                    error = %err,
                                    "failed to read tenant account from billing ledger (fail-closed)"
                                );
                                report.alerts_failed += 1;
                                continue;
                            }
                        },
                    };
                    let units = rows.first().map(|r| r.current_units).unwrap_or(0);
                    let rules: Vec<QuotaAlertRule> = rows
                        .iter()
                        .map(|r| QuotaAlertRule {
                            threshold_percent: r.threshold_percent,
                            enabled: true,
                            channel: r.channel.clone(),
                            destination: r.destination.clone(),
                            last_triggered_cycle: r.last_triggered_cycle.clone(),
                            last_triggered_at: r.last_triggered_at,
                        })
                        .collect();
                    (rules, plan_tier, units)
                } else {
                    let fallback_rules: Vec<QuotaAlertRule> = self
                        .alerts
                        .get_rules(&tenant_id)
                        .into_iter()
                        .filter(|r| r.enabled)
                        .collect();
                    if fallback_rules.is_empty() {
                        continue;
                    }
                    let plan_tier = match self.ledger.get_account(&tenant_id) {
                        Ok(acc) => acc.map(|a| a.plan_tier),
                        Err(err) => {
                            tracing::error!(
                                tenant_id = %tenant_id,
                                error = %err,
                                "failed to read tenant account from billing ledger (fail-closed)"
                            );
                            report.alerts_failed += 1;
                            continue;
                        }
                    };
                    let units: u64 = match self.ledger.meter_events_in_window(
                        &tenant_id,
                        period_start,
                        period_end,
                    ) {
                        Ok(evs) => evs.iter().map(|e| e.units).sum(),
                        Err(err) => {
                            tracing::error!(
                                tenant_id = %tenant_id,
                                error = %err,
                                "failed to read meter events from billing ledger (fail-closed)"
                            );
                            report.alerts_failed += 1;
                            continue;
                        }
                    };
                    (fallback_rules, plan_tier, units)
                }
            } else {
                let fallback_rules = self.alerts.get_rules(&tenant_id);
                if fallback_rules.is_empty() {
                    continue;
                }
                let plan_tier = match self.ledger.get_account(&tenant_id) {
                    Ok(acc) => acc.map(|a| a.plan_tier),
                    Err(err) => {
                        tracing::error!(
                            tenant_id = %tenant_id,
                            error = %err,
                            "failed to read tenant account from billing ledger (fail-closed)"
                        );
                        report.alerts_failed += 1;
                        continue;
                    }
                };
                let units: u64 =
                    match self
                        .ledger
                        .meter_events_in_window(&tenant_id, period_start, period_end)
                    {
                        Ok(evs) => evs.iter().map(|e| e.units).sum(),
                        Err(err) => {
                            tracing::error!(
                                tenant_id = %tenant_id,
                                error = %err,
                                "failed to read meter events from billing ledger (fail-closed)"
                            );
                            report.alerts_failed += 1;
                            continue;
                        }
                    };
                (fallback_rules, plan_tier, units)
            };

            if rules.is_empty() {
                continue;
            }
            report.tenants_checked += 1;

            let plan_tier = plan_tier_opt.as_deref().unwrap_or("starter");
            let included_units = self
                .plans
                .iter()
                .find(|p| p.plan_tier == plan_tier)
                .or_else(|| self.plans.first())
                .map(|p| p.included_units)
                .unwrap_or(10_000)
                .max(1);

            let usage_percent = current_units.saturating_mul(100) / included_units;

            let triggered: Vec<(QuotaAlertRule, String)> = rules
                .into_iter()
                .filter(|r| r.enabled && usage_percent >= u64::from(r.threshold_percent))
                .map(|r| {
                    let idempotency_key =
                        format!("quota:{tenant_id}:{cycle_key}:{}", r.threshold_percent);
                    (r, idempotency_key)
                })
                .collect();

            if triggered.is_empty() {
                continue;
            }

            let delivery_outcomes: Vec<bool> = if let Some(pool) = &self.pool {
                let inputs: Vec<billing_api::QuotaAlertDeliveryInput<'_>> = triggered
                    .iter()
                    .map(|(rule, key)| billing_api::QuotaAlertDeliveryInput {
                        threshold_percent: rule.threshold_percent,
                        channel: &rule.channel,
                        destination: &rule.destination,
                        idempotency_key: key,
                    })
                    .collect();
                match billing_api::pg_record_quota_alert_deliveries_for_tenant(
                    pool, &tenant_id, &cycle_key, &inputs,
                )
                .await
                {
                    Ok(outcomes) => {
                        for ((rule, idempotency_key), &inserted) in
                            triggered.iter().zip(outcomes.iter())
                        {
                            if inserted {
                                let _ = self.alerts.record_delivery(
                                    &tenant_id,
                                    &cycle_key,
                                    rule.threshold_percent,
                                    idempotency_key,
                                    now,
                                );
                            }
                        }
                        outcomes
                    }
                    Err(err) => {
                        tracing::warn!(
                            tenant_id = %tenant_id,
                            error = %err,
                            "failed to record quota alert delivery in postgres"
                        );
                        vec![false; triggered.len()]
                    }
                }
            } else {
                triggered
                    .iter()
                    .map(|(rule, idempotency_key)| {
                        self.alerts.record_delivery(
                            &tenant_id,
                            &cycle_key,
                            rule.threshold_percent,
                            idempotency_key,
                            now,
                        )
                    })
                    .collect()
            };

            for ((rule, idempotency_key), first_time) in
                triggered.into_iter().zip(delivery_outcomes)
            {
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
                            tracing::warn!(
                                idempotency_key = %notification.idempotency_key,
                                tenant_id = %notification.tenant_id,
                                channel = %notification.channel,
                                error = %err,
                                "failed to deliver quota alert notification"
                            );
                            self.metrics
                                .quota_alerts_failed
                                .fetch_add(1, Ordering::Relaxed);
                            report.alerts_failed += 1;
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
                        if report.alerts_triggered > 0 || report.alerts_failed > 0 {
                            tracing::info!(
                                tenants_checked = report.tenants_checked,
                                alerts_triggered = report.alerts_triggered,
                                alerts_failed = report.alerts_failed,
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
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use axum::Router;
    use std::sync::atomic::AtomicUsize;

    fn sample_notification(channel: &str, destination: &str) -> QuotaAlertNotification {
        QuotaAlertNotification {
            idempotency_key: "quota:tenant-1:2026-12:80".to_string(),
            tenant_id: "tenant-1".to_string(),
            cycle_key: "2026-12".to_string(),
            threshold_percent: 80,
            current_units: 850,
            included_units: 1000,
            usage_percent: 85,
            channel: channel.to_string(),
            destination: destination.to_string(),
            triggered_at: Utc::now(),
        }
    }

    #[test]
    fn validate_webhook_url_static_blocks_ssrf_targets_and_allows_public_https() {
        for blocked in [
            "http://127.0.0.1:8080/hook",
            "http://localhost:9000/hook",
            "http://sub.localhost/hook",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/hook",
            "http://172.16.0.5/hook",
            "http://192.168.1.10/hook",
            "http://100.64.0.1/hook",
            "http://0.0.0.0/hook",
            "http://[::1]:8080/hook",
            "http://[::ffff:127.0.0.1]/hook",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "http://[fe80::1]/hook",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://service.internal/hook",
            "http://user:pass@hooks.example.com/alert",
            "ftp://hooks.example.com/alert",
        ] {
            assert!(
                validate_webhook_url_static(blocked).is_err(),
                "expected SSRF URL '{blocked}' to be rejected"
            );
        }

        assert!(validate_webhook_url_static("https://hooks.example.com/arkhe").is_ok());
        assert!(validate_webhook_url_static("https://93.184.216.34/webhook").is_ok());
    }

    #[tokio::test]
    async fn http_webhook_notifier_blocks_loopback_by_default_and_unconfigured_email() {
        let notifier = HttpWebhookAlertNotifier::new(RetryPolicy {
            max_attempts: 2,
            base_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(5),
        });

        let loopback = sample_notification("webhook", "http://127.0.0.1:9/hook");
        let err = notifier.notify(&loopback).await.unwrap_err();
        assert!(!err.retryable, "SSRF rejection must be permanent: {err}");

        let email = sample_notification("email", "ops@example.com");
        let email_err = notifier.notify(&email).await.unwrap_err();
        assert!(
            !email_err.retryable && email_err.message.contains("ARKHE_ALERT_EMAIL_RELAY_URL"),
            "unexpected email error: {email_err}"
        );
    }

    fn assert_valid_w3c_traceparent(raw: &str, expected_trace_id: &str) {
        let parts: Vec<&str> = raw.split('-').collect();
        assert_eq!(
            parts.len(),
            4,
            "traceparent deve ter 4 segmentos W3C (00-<32hex>-<16hex>-<2hex>), obtido: {raw}"
        );
        assert_eq!(parts[0], "00", "versão W3C inválida em traceparent: {raw}");
        assert_eq!(
            parts[1].len(),
            32,
            "trace_id deve ter 32 dígitos hexadecimais: {raw}"
        );
        assert!(
            parts[1]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "trace_id deve ser hexadecimal minúsculo: {raw}"
        );
        assert_eq!(
            parts[1], expected_trace_id,
            "traceparent deve preservar o trace_id pai ativo: {raw}"
        );
        assert_eq!(
            parts[2].len(),
            16,
            "parent_id deve ter 16 dígitos hexadecimais: {raw}"
        );
        assert!(
            parts[2]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                && parts[2].bytes().any(|b| b != b'0'),
            "parent_id deve ser hexadecimal minúsculo não-nulo: {raw}"
        );
        assert_eq!(
            parts[3].len(),
            2,
            "trace_flags deve ter 2 dígitos hexadecimais: {raw}"
        );
        assert!(
            parts[3]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "trace_flags deve ser hexadecimal minúsculo: {raw}"
        );
    }

    #[tokio::test]
    async fn http_webhook_notifier_retries_transient_503_and_signs_payload() {
        use std::collections::HashMap;
        use tracing::Instrument as _;

        static TELEMETRY_INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
        TELEMETRY_INIT
            .get_or_init(|| async {
                let _ = arkhe_telemetry::init("arkhe-provenance-mcp-test", "info").await;
            })
            .await;

        #[derive(Clone)]
        struct CapturedWebhook {
            idempotency_key: String,
            signature: Option<String>,
            traceparent: Option<String>,
            tracestate: Option<String>,
            payload: QuotaAlertNotification,
        }

        #[derive(Clone)]
        struct HookState {
            attempts: Arc<AtomicUsize>,
            attempt_traceparents: Arc<Mutex<Vec<Option<String>>>>,
            received: Arc<Mutex<Vec<CapturedWebhook>>>,
        }

        let hook_state = HookState {
            attempts: Arc::new(AtomicUsize::new(0)),
            attempt_traceparents: Arc::new(Mutex::new(Vec::new())),
            received: Arc::new(Mutex::new(Vec::new())),
        };
        let app =
            Router::new()
                .route(
                    "/hook",
                    post(
                        |State(st): State<HookState>,
                         headers: HeaderMap,
                         body: axum::body::Bytes| async move {
                            let traceparent = headers
                                .get("traceparent")
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_string);
                            let tracestate = headers
                                .get("tracestate")
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_string);
                            st.attempt_traceparents
                                .lock()
                                .unwrap()
                                .push(traceparent.clone());
                            let attempt = st.attempts.fetch_add(1, Ordering::SeqCst);
                            if attempt == 0 {
                                return StatusCode::SERVICE_UNAVAILABLE;
                            }
                            let idem = headers
                                .get("x-arkhe-idempotency-key")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string();
                            let sig = headers
                                .get("x-arkhe-signature")
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_string);
                            let payload: QuotaAlertNotification =
                                serde_json::from_slice(&body).expect("valid JSON notification");
                            st.received.lock().unwrap().push(CapturedWebhook {
                                idempotency_key: idem,
                                signature: sig,
                                traceparent,
                                tracestate,
                                payload,
                            });
                            StatusCode::OK
                        },
                    ),
                )
                .with_state(hook_state.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let notifier = HttpWebhookAlertNotifier::new(RetryPolicy {
            max_attempts: 3,
            base_delay: Duration::from_millis(5),
            max_delay: Duration::from_millis(20),
        })
        .with_signing_secret(Some("whsec_test_secret".to_string()))
        .with_allow_private_addrs_for_testing(true);

        let parent_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
        let mut incoming_trace = HashMap::new();
        incoming_trace.insert(
            "traceparent".to_string(),
            format!("00-{parent_trace_id}-00f067aa0ba902b7-01"),
        );
        incoming_trace.insert("tracestate".to_string(), "arkhe=webhook-test".to_string());
        let webhook_span = tracing::info_span!("test.meter_worker.webhook_delivery");
        arkhe_telemetry::restore_parent(&webhook_span, &incoming_trace);

        let notif = sample_notification("webhook", &format!("http://{addr}/hook"));
        notifier
            .notify(&notif)
            .instrument(webhook_span)
            .await
            .expect("webhook delivery succeeds after retry");

        assert_eq!(hook_state.attempts.load(Ordering::SeqCst), 2);
        let attempt_tps = hook_state.attempt_traceparents.lock().unwrap();
        assert_eq!(attempt_tps.len(), 2);
        for (idx, tp) in attempt_tps.iter().enumerate() {
            let received_tp = tp.as_deref().unwrap_or_else(|| {
                panic!("tentativa {idx} do webhook deve enviar cabeçalho W3C traceparent")
            });
            assert_valid_w3c_traceparent(received_tp, parent_trace_id);
        }
        let captured = hook_state.received.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].idempotency_key, notif.idempotency_key);
        let sig = captured[0]
            .signature
            .as_deref()
            .expect("X-Arkhe-Signature header");
        assert!(sig.starts_with("t=") && sig.contains(",v1="), "sig={sig}");
        let tp = captured[0]
            .traceparent
            .as_deref()
            .expect("cabeçalho W3C traceparent ausente na entrega de webhook");
        assert_valid_w3c_traceparent(tp, parent_trace_id);
        assert_eq!(
            captured[0].tracestate.as_deref(),
            Some("arkhe=webhook-test"),
            "tracestate deve ser propagado no webhook"
        );
        assert_eq!(captured[0].payload.tenant_id, "tenant-1");
        assert_eq!(captured[0].payload.threshold_percent, 80);
    }

    #[tokio::test]
    async fn evaluator_increments_failed_metric_on_terminal_delivery_error() {
        let app = Router::new().route("/fail", post(|| async { StatusCode::BAD_REQUEST }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let ledger = Arc::new(BillingLedger::new());
        let now = Utc::now();
        ledger
            .upsert_account(arkhe_platform::TenantBillingAccount {
                tenant_id: "tenant-fail".into(),
                stripe_customer_id: "cus_fail".into(),
                stripe_subscription_id: Some("sub_fail".into()),
                plan_tier: "starter".into(),
                status: "active".into(),
                updated_at: now,
            })
            .unwrap();
        for i in 0..2 {
            ledger
                .record_event(arkhe_platform::LedgerMeterEvent {
                    tenant_id: "tenant-fail".into(),
                    seat: "seat-1".into(),
                    idempotency_key: format!("ev-fail-{i}"),
                    receipt_id: format!("{:064x}", 100 + i),
                    overall: "PASS".into(),
                    units: 1,
                    recorded_at: now,
                    stripe_usage_record_id: None,
                })
                .unwrap();
        }

        let alerts = Arc::new(QuotaAlertStore::new());
        alerts.set_rules(
            "tenant-fail",
            vec![QuotaAlertRule {
                threshold_percent: 80,
                enabled: true,
                channel: "webhook".into(),
                destination: format!("http://{addr}/fail"),
                last_triggered_cycle: None,
                last_triggered_at: None,
            }],
        );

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
                base_delay: Duration::from_millis(1),
                max_delay: Duration::from_millis(5),
            })
            .with_allow_private_addrs_for_testing(true),
        );
        let metrics = Arc::new(MetricsRegistry::default());
        let evaluator =
            QuotaAlertEvaluator::new(None, ledger, plans, alerts, notifier, Arc::clone(&metrics));

        let report = evaluator.evaluate_at(now).await;
        assert_eq!(report.tenants_checked, 1);
        assert_eq!(report.alerts_triggered, 0);
        assert_eq!(report.alerts_failed, 1);
        assert_eq!(metrics.quota_alerts_failed.load(Ordering::Relaxed), 1);
        let prom = metrics.render_prometheus();
        assert!(
            prom.contains("arkhe_billing_quota_alerts_failed_total 1"),
            "missing failed alerts metric in prometheus output:\n{prom}"
        );
    }

    #[tokio::test]
    async fn deliver_once_ignores_env_proxy_and_delivers_directly_to_validated_addr() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct ProxyEnvGuard {
            saved: Vec<(&'static str, Option<String>)>,
        }

        impl ProxyEnvGuard {
            fn set(proxy_url: &str) -> Self {
                let proxy_keys = [
                    "HTTP_PROXY",
                    "HTTPS_PROXY",
                    "ALL_PROXY",
                    "http_proxy",
                    "https_proxy",
                    "all_proxy",
                ];
                let no_proxy_keys = ["NO_PROXY", "no_proxy"];
                let mut saved = Vec::with_capacity(proxy_keys.len() + no_proxy_keys.len());
                for &k in &proxy_keys {
                    saved.push((k, std::env::var(k).ok()));
                    std::env::set_var(k, proxy_url);
                }
                for &k in &no_proxy_keys {
                    saved.push((k, std::env::var(k).ok()));
                    std::env::remove_var(k);
                }
                Self { saved }
            }
        }

        impl Drop for ProxyEnvGuard {
            fn drop(&mut self) {
                for (k, v) in &self.saved {
                    match v {
                        Some(val) => std::env::set_var(k, val),
                        None => std::env::remove_var(k),
                    }
                }
            }
        }

        static PROXY_ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        let _env_lock = PROXY_ENV_LOCK.lock().await;

        let trap_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let trap_addr = trap_listener.local_addr().unwrap();
        let trap_hits = Arc::new(AtomicUsize::new(0));
        let trap_hits_bg = Arc::clone(&trap_hits);
        let trap_task = tokio::spawn(async move {
            while let Ok((mut socket, _)) = trap_listener.accept().await {
                trap_hits_bg.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntrap",
                    )
                    .await;
            }
        });

        let target_hits = Arc::new(AtomicUsize::new(0));
        let target_sigs = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
        let target_hits_bg = Arc::clone(&target_hits);
        let target_sigs_bg = Arc::clone(&target_sigs);
        let app = Router::new().route(
            "/hook",
            post(move |headers: HeaderMap| {
                let target_hits = Arc::clone(&target_hits_bg);
                let target_sigs = Arc::clone(&target_sigs_bg);
                async move {
                    target_hits.fetch_add(1, Ordering::SeqCst);
                    let sig = headers
                        .get("x-arkhe-signature")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    target_sigs.lock().unwrap().push(sig);
                    StatusCode::OK
                }
            }),
        );
        let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_task = tokio::spawn(async move {
            axum::serve(target_listener, app).await.unwrap();
        });

        let _proxy_env = ProxyEnvGuard::set(&format!("http://{trap_addr}"));

        let notifier = HttpWebhookAlertNotifier::new(RetryPolicy {
            max_attempts: 1,
            base_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(5),
        })
        .with_signing_secret(Some("whsec_proxy_bypass_guard".to_string()))
        .with_allow_private_addrs_for_testing(true);

        let target_url = format!("http://{target_addr}/hook");
        let notif = sample_notification("webhook", &target_url);
        let body = serde_json::to_vec(&notif).unwrap();

        notifier
            .deliver_once(&target_url, &notif, &body)
            .await
            .expect(
                "deliver_once deve entregar diretamente ao endereço validado ignorando HTTP_PROXY",
            );

        assert_eq!(
            trap_hits.load(Ordering::SeqCst),
            0,
            "listener armadilha de HTTP_PROXY não pode receber nenhuma conexão do webhook"
        );
        assert_eq!(
            target_hits.load(Ordering::SeqCst),
            1,
            "destino validado deve receber exatamente 1 entrega direta do webhook"
        );
        let sigs = target_sigs.lock().unwrap();
        assert_eq!(sigs.len(), 1);
        let sig = sigs[0]
            .as_deref()
            .expect("cabeçalho X-Arkhe-Signature deve estar presente na entrega direta");
        assert!(sig.starts_with("t=") && sig.contains(",v1="), "sig={sig}");

        trap_task.abort();
        target_task.abort();
    }
}
