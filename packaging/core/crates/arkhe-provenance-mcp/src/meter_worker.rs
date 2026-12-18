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

/// Default per-attempt HTTP timeout for outbound quota alert webhook requests.
pub const DEFAULT_WEBHOOK_TIMEOUT: Duration = Duration::from_secs(10);

/// Returns `true` if `ip` belongs to a loopback, private, link-local, metadata,
/// multicast, unspecified, documentation, CGNAT, or reserved address range.
pub fn is_disallowed_webhook_ip(ip: IpAddr) -> bool {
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
                || (a == 100 && (b & 0b1100_0000) == 64)
                || (a == 198 && (b == 18 || b == 19))
                || a >= 240
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_disallowed_webhook_ip(IpAddr::V4(mapped));
            }
            let seg = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00
                || (seg[0] & 0xffc0) == 0xfe80
                || (seg[0] == 0x2001 && seg[1] == 0x0db8)
        }
    }
}

/// Statically validate a tenant-supplied webhook URL before persistence or dispatch.
///
/// Rejects non-HTTP(S) schemes, credentials in userinfo, localhost/internal domain
/// suffixes, and literal IP addresses in loopback, private, link-local, metadata,
/// or multicast ranges.
pub fn validate_webhook_url_static(raw_url: &str) -> Result<reqwest::Url, &'static str> {
    let dest = raw_url.trim();
    let parsed = reqwest::Url::parse(dest)
        .map_err(|_| "valid http(s) URL destination is required for webhook alerts")?;
    if !matches!(parsed.scheme(), "https" | "http") || !parsed.origin().is_tuple() {
        return Err("webhook destination must use https or http with a valid host");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("webhook destination must not embed credentials in URL");
    }
    let host_raw = parsed
        .host_str()
        .ok_or("webhook destination must include a valid host")?;
    let host_unbracketed = host_raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_raw);
    if let Ok(ip) = host_unbracketed.parse::<IpAddr>() {
        if is_disallowed_webhook_ip(ip) {
            return Err("webhook destination must not target loopback, private, link-local, metadata, or multicast IP ranges");
        }
        return Ok(parsed);
    }
    let host_lower = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if host_lower.is_empty()
        || host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower.ends_with(".local")
        || host_lower.ends_with(".internal")
        || host_lower == "metadata"
        || host_lower == "metadata.google.internal"
    {
        return Err("webhook destination must not target localhost or internal hostnames");
    }
    Ok(parsed)
}

/// Resolve DNS for `url` and verify every resolved IP address against SSRF rules.
pub async fn resolve_and_validate_webhook_addrs(
    url: &reqwest::Url,
    allow_private_ips: bool,
) -> Result<Vec<SocketAddr>, AlertDeliveryError> {
    let host_raw = url.host_str().ok_or_else(|| AlertDeliveryError {
        message: "webhook URL missing host".to_string(),
        retryable: false,
        status_code: None,
    })?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| AlertDeliveryError {
            message: "webhook URL missing port".to_string(),
            retryable: false,
            status_code: None,
        })?;
    let host_unbracketed = host_raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_raw);

    let addrs: Vec<SocketAddr> = if let Ok(ip) = host_unbracketed.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        tokio::net::lookup_host((host_unbracketed, port))
            .await
            .map_err(|err| AlertDeliveryError {
                message: format!("DNS resolution failed for {host_unbracketed}: {err}"),
                retryable: true,
                status_code: None,
            })?
            .collect()
    };

    if addrs.is_empty() {
        return Err(AlertDeliveryError {
            message: format!("DNS resolution returned no addresses for {host_unbracketed}"),
            retryable: true,
            status_code: None,
        });
    }

    if !allow_private_ips {
        for addr in &addrs {
            if is_disallowed_webhook_ip(addr.ip()) {
                return Err(AlertDeliveryError {
                    message: format!(
                        "webhook target {host_unbracketed} resolved to disallowed IP {}",
                        addr.ip()
                    ),
                    retryable: false,
                    status_code: None,
                });
            }
        }
    }

    Ok(addrs)
}

/// Production SSRF-guarded HTTP webhook (and optional email-relay) quota alert notifier.
#[derive(Debug, Clone)]
pub struct HttpWebhookAlertNotifier {
    pub retry_policy: RetryPolicy,
    pub timeout: Duration,
    pub signing_secret: Option<String>,
    pub email_relay_url: Option<String>,
    allow_private_ips: bool,
}

impl Default for HttpWebhookAlertNotifier {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpWebhookAlertNotifier {
    pub fn new() -> Self {
        Self {
            retry_policy: RetryPolicy::default(),
            timeout: DEFAULT_WEBHOOK_TIMEOUT,
            signing_secret: None,
            email_relay_url: None,
            allow_private_ips: false,
        }
    }

    /// Construct from runtime environment variables:
    /// - `ARKHE_ALERT_WEBHOOK_SIGNING_SECRET`: optional HMAC-SHA256 signing secret
    /// - `ARKHE_ALERT_EMAIL_RELAY_URL`: optional HTTP relay endpoint for `email` channel alerts
    pub fn from_env() -> Self {
        let signing_secret = std::env::var("ARKHE_ALERT_WEBHOOK_SIGNING_SECRET")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        let email_relay_url = std::env::var("ARKHE_ALERT_EMAIL_RELAY_URL")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        Self {
            retry_policy: RetryPolicy::default(),
            timeout: DEFAULT_WEBHOOK_TIMEOUT,
            signing_secret,
            email_relay_url,
            allow_private_ips: false,
        }
    }

    pub fn with_retry_policy(mut self, retry_policy: RetryPolicy) -> Self {
        self.retry_policy = retry_policy;
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_signing_secret(mut self, signing_secret: Option<String>) -> Self {
        self.signing_secret = signing_secret
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self
    }

    pub fn with_email_relay_url(mut self, email_relay_url: Option<String>) -> Self {
        self.email_relay_url = email_relay_url
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self
    }

    /// Explicitly permit loopback/private target IPs for local integration test receivers.
    /// Production callers must leave this `false` (the default).
    #[doc(hidden)]
    pub fn with_allow_private_ips_for_tests(mut self, allow: bool) -> Self {
        self.allow_private_ips = allow;
        self
    }

    fn resolve_target_and_payload(
        &self,
        notification: &QuotaAlertNotification,
    ) -> Result<(reqwest::Url, Vec<u8>), AlertDeliveryError> {
        let (target_url, payload_value) = match notification.channel.as_str() {
            "webhook" => (
                notification.destination.as_str(),
                serde_json::json!({
                    "schema": "arkhe-quota-alert/v1",
                    "event": "billing.quota_alert",
                    "idempotency_key": notification.idempotency_key,
                    "tenant_id": notification.tenant_id,
                    "cycle_key": notification.cycle_key,
                    "threshold_percent": notification.threshold_percent,
                    "current_units": notification.current_units,
                    "included_units": notification.included_units,
                    "usage_percent": notification.usage_percent,
                    "channel": notification.channel,
                    "destination": notification.destination,
                    "triggered_at": notification.triggered_at,
                }),
            ),
            "email" => {
                let relay_url = self.email_relay_url.as_deref().ok_or_else(|| {
                    AlertDeliveryError {
                        message: "email alert channel is not configured (ARKHE_ALERT_EMAIL_RELAY_URL unset)"
                            .to_string(),
                        retryable: false,
                        status_code: None,
                    }
                })?;
                (
                    relay_url,
                    serde_json::json!({
                        "schema": "arkhe-quota-alert-email/v1",
                        "event": "billing.quota_alert",
                        "to": notification.destination,
                        "idempotency_key": notification.idempotency_key,
                        "tenant_id": notification.tenant_id,
                        "cycle_key": notification.cycle_key,
                        "threshold_percent": notification.threshold_percent,
                        "current_units": notification.current_units,
                        "included_units": notification.included_units,
                        "usage_percent": notification.usage_percent,
                        "channel": notification.channel,
                        "triggered_at": notification.triggered_at,
                    }),
                )
            }
            other => {
                return Err(AlertDeliveryError {
                    message: format!("unsupported alert channel '{other}'"),
                    retryable: false,
                    status_code: None,
                });
            }
        };

        let parsed = if self.allow_private_ips {
            let parsed =
                reqwest::Url::parse(target_url.trim()).map_err(|err| AlertDeliveryError {
                    message: format!("invalid webhook URL: {err}"),
                    retryable: false,
                    status_code: None,
                })?;
            if !matches!(parsed.scheme(), "https" | "http") || !parsed.origin().is_tuple() {
                return Err(AlertDeliveryError {
                    message: "webhook URL must use http or https with a valid host".to_string(),
                    retryable: false,
                    status_code: None,
                });
            }
            parsed
        } else {
            validate_webhook_url_static(target_url).map_err(|msg| AlertDeliveryError {
                message: msg.to_string(),
                retryable: false,
                status_code: None,
            })?
        };

        let body = serde_json::to_vec(&payload_value).map_err(|err| AlertDeliveryError {
            message: format!("failed to serialize quota alert payload: {err}"),
            retryable: false,
            status_code: None,
        })?;
        Ok((parsed, body))
    }

    fn sign_payload(&self, timestamp_unix: i64, body: &[u8]) -> Option<String> {
        let secret = self.signing_secret.as_deref()?;
        let mut signed = Vec::with_capacity(32 + body.len());
        signed.extend_from_slice(timestamp_unix.to_string().as_bytes());
        signed.push(b'.');
        signed.extend_from_slice(body);
        let mac = arkhe_platform::hmac_sha256(secret.as_bytes(), &signed);
        Some(format!("t={timestamp_unix},v1={}", hex::encode(mac)))
    }
}

impl AlertNotifier for HttpWebhookAlertNotifier {
    fn notify<'a>(
        &'a self,
        notification: &'a QuotaAlertNotification,
    ) -> Pin<Box<dyn Future<Output = Result<(), AlertDeliveryError>> + Send + 'a>> {
        Box::pin(async move {
            let (parsed_url, body) = self.resolve_target_and_payload(notification)?;
            let max_attempts = self.retry_policy.max_attempts.max(1);
            let mut attempt = 0u32;

            loop {
                let resolved_addrs =
                    match resolve_and_validate_webhook_addrs(&parsed_url, self.allow_private_ips)
                        .await
                    {
                        Ok(addrs) => addrs,
                        Err(err) if err.retryable && attempt + 1 < max_attempts => {
                            let delay = self.retry_policy.delay_for_attempt(attempt);
                            attempt += 1;
                            tracing::warn!(
                                tenant_id = %notification.tenant_id,
                                idempotency_key = %notification.idempotency_key,
                                attempt,
                                delay_ms = delay.as_millis() as u64,
                                error = %err,
                                "retrying quota alert webhook after DNS failure"
                            );
                            tokio::time::sleep(delay).await;
                            continue;
                        }
                        Err(err) => return Err(err),
                    };

                let mut client_builder = reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .timeout(self.timeout);

                if let Some(host_str) = parsed_url.host_str() {
                    let unbracketed = host_str
                        .strip_prefix('[')
                        .and_then(|s| s.strip_suffix(']'))
                        .unwrap_or(host_str);
                    if unbracketed.parse::<IpAddr>().is_err() {
                        client_builder = client_builder.resolve_to_addrs(host_str, &resolved_addrs);
                    }
                }

                let client = client_builder.build().map_err(|err| AlertDeliveryError {
                    message: format!("failed to build webhook HTTP client: {err}"),
                    retryable: false,
                    status_code: None,
                })?;

                let mut req = client
                    .post(parsed_url.clone())
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .header("X-Arkhe-Event", "billing.quota_alert")
                    .header("X-Arkhe-Idempotency-Key", &notification.idempotency_key)
                    .body(body.clone());

                if let Some(sig) = self.sign_payload(Utc::now().timestamp(), &body) {
                    req = req.header("X-Arkhe-Signature", sig);
                }

                let send_res = req.send().await;
                match send_res {
                    Ok(resp) if resp.status().is_success() => return Ok(()),
                    Ok(resp) => {
                        let status = resp.status().as_u16();
                        let retryable = status == 429 || (500..=599).contains(&status);
                        let err = AlertDeliveryError {
                            message: format!("webhook receiver returned HTTP {status}"),
                            retryable,
                            status_code: Some(status),
                        };
                        if retryable && attempt + 1 < max_attempts {
                            let delay = self.retry_policy.delay_for_attempt(attempt);
                            attempt += 1;
                            tracing::warn!(
                                tenant_id = %notification.tenant_id,
                                idempotency_key = %notification.idempotency_key,
                                attempt,
                                status_code = status,
                                delay_ms = delay.as_millis() as u64,
                                "retrying quota alert webhook delivery after transient HTTP error"
                            );
                            tokio::time::sleep(delay).await;
                            continue;
                        }
                        return Err(err);
                    }
                    Err(err) => {
                        let delivery_err = AlertDeliveryError {
                            message: format!("webhook transport error: {err}"),
                            retryable: true,
                            status_code: None,
                        };
                        if attempt + 1 < max_attempts {
                            let delay = self.retry_policy.delay_for_attempt(attempt);
                            attempt += 1;
                            tracing::warn!(
                                tenant_id = %notification.tenant_id,
                                idempotency_key = %notification.idempotency_key,
                                attempt,
                                delay_ms = delay.as_millis() as u64,
                                error = %err,
                                "retrying quota alert webhook delivery after transport error"
                            );
                            tokio::time::sleep(delay).await;
                            continue;
                        }
                        return Err(delivery_err);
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
                                            metrics
                                                .quota_alerts_failed
                                                .fetch_add(1, Ordering::Relaxed);
                                            tenant_report.alerts_failed += 1;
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
                    report.alerts_failed += tenant_report.alerts_failed;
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
    use axum::body::Bytes;
    use axum::extract::State as AxumState;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use axum::Router;
    use std::sync::atomic::AtomicUsize;

    fn sample_notification(channel: &str, destination: &str) -> QuotaAlertNotification {
        QuotaAlertNotification {
            idempotency_key: "quota:tenant-a:2026-12:80".to_string(),
            tenant_id: "tenant-a".to_string(),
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
    fn validate_webhook_url_static_rejects_private_loopback_metadata_and_accepts_public() {
        for bad in [
            "http://127.0.0.1:8080/hook",
            "https://127.0.0.2/hook",
            "http://10.0.0.5/hook",
            "http://172.16.0.1/hook",
            "http://192.168.1.1/hook",
            "http://169.254.169.254/latest/meta-data/",
            "http://100.64.0.1/hook",
            "http://224.0.0.1/hook",
            "http://0.0.0.0/hook",
            "http://[::1]:8080/hook",
            "http://[fe80::1]/hook",
            "http://[fc00::1]/hook",
            "http://[::ffff:127.0.0.1]/hook",
            "http://localhost:9000/hook",
            "https://sub.localhost/hook",
            "https://service.internal/hook",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://user:pass@hooks.example.com/hook",
            "ftp://hooks.example.com/hook",
        ] {
            assert!(
                validate_webhook_url_static(bad).is_err(),
                "expected SSRF guard to reject {bad}"
            );
        }

        for good in [
            "https://hooks.example.com/arkhe-alerts",
            "https://93.184.216.34/webhook",
            "http://hooks.example.org:8443/v1/notify",
        ] {
            assert!(
                validate_webhook_url_static(good).is_ok(),
                "expected SSRF guard to accept {good}"
            );
        }
    }

    #[tokio::test]
    async fn http_webhook_notifier_blocks_ssrf_targets_without_connecting() {
        let notifier = HttpWebhookAlertNotifier::new();
        for bad_dest in [
            "http://127.0.0.1:1/hook",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]:8080/hook",
            "http://localhost:8080/hook",
        ] {
            let notif = sample_notification("webhook", bad_dest);
            let err = notifier
                .notify(&notif)
                .await
                .expect_err("SSRF target must fail");
            assert!(!err.retryable, "SSRF error should be non-retryable: {err}");
        }
    }

    #[tokio::test]
    async fn http_webhook_notifier_retries_transient_5xx_and_signs_payload() {
        #[derive(Clone)]
        struct HookState {
            attempts: Arc<AtomicUsize>,
            received_sig: Arc<Mutex<Option<String>>>,
            received_body: Arc<Mutex<Option<Vec<u8>>>>,
            received_key: Arc<Mutex<Option<String>>>,
        }

        let state = HookState {
            attempts: Arc::new(AtomicUsize::new(0)),
            received_sig: Arc::new(Mutex::new(None)),
            received_body: Arc::new(Mutex::new(None)),
            received_key: Arc::new(Mutex::new(None)),
        };

        let app = Router::new()
            .route(
                "/hook",
                post(
                    |AxumState(st): AxumState<HookState>, headers: HeaderMap, body: Bytes| async move {
                        let attempt = st.attempts.fetch_add(1, Ordering::SeqCst);
                        if attempt == 0 {
                            return StatusCode::INTERNAL_SERVER_ERROR;
                        }
                        *st.received_sig.lock().unwrap() = headers
                            .get("x-arkhe-signature")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        *st.received_key.lock().unwrap() = headers
                            .get("x-arkhe-idempotency-key")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        *st.received_body.lock().unwrap() = Some(body.to_vec());
                        StatusCode::OK
                    },
                ),
            )
            .with_state(state.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let secret = "whsec_test_alert_signing_secret";
        let notifier = HttpWebhookAlertNotifier::new()
            .with_retry_policy(RetryPolicy {
                max_attempts: 3,
                base_delay: Duration::from_millis(10),
                max_delay: Duration::from_millis(20),
            })
            .with_signing_secret(Some(secret.to_string()))
            .with_allow_private_ips_for_tests(true);

        let notif = sample_notification("webhook", &format!("http://{addr}/hook"));
        notifier
            .notify(&notif)
            .await
            .expect("webhook retry succeeds");

        assert_eq!(state.attempts.load(Ordering::SeqCst), 2);
        assert_eq!(
            state.received_key.lock().unwrap().as_deref(),
            Some("quota:tenant-a:2026-12:80")
        );
        let sig = state
            .received_sig
            .lock()
            .unwrap()
            .clone()
            .expect("X-Arkhe-Signature header");
        let body = state
            .received_body
            .lock()
            .unwrap()
            .clone()
            .expect("JSON body");
        let mut parts = sig.split(',');
        let ts = parts.next().unwrap().strip_prefix("t=").unwrap();
        let v1 = parts.next().unwrap().strip_prefix("v1=").unwrap();
        let mut signed = Vec::new();
        signed.extend_from_slice(ts.as_bytes());
        signed.push(b'.');
        signed.extend_from_slice(&body);
        let expected = hex::encode(arkhe_platform::hmac_sha256(secret.as_bytes(), &signed));
        assert_eq!(v1, expected);
    }

    #[tokio::test]
    async fn evaluator_increments_failed_metric_on_terminal_delivery_failure() {
        let ledger = Arc::new(BillingLedger::new());
        let alerts = Arc::new(QuotaAlertStore::new());
        let metrics = Arc::new(MetricsRegistry::default());
        let now = Utc::now();

        let mut plans =
            arkhe_platform::commercial_plans("USD", String::new(), String::new(), String::new());
        for plan in &mut plans {
            if plan.plan_tier == "starter" {
                plan.included_units = 1;
            }
        }
        ledger
            .record_event(arkhe_platform::LedgerMeterEvent {
                tenant_id: "tenant-fail".to_string(),
                seat: "seat-1".to_string(),
                idempotency_key: "ev-fail-1".to_string(),
                receipt_id: "a".repeat(64),
                overall: "PASS".to_string(),
                units: 1,
                recorded_at: now,
                stripe_usage_record_id: None,
            })
            .unwrap();
        alerts.set_rules(
            "tenant-fail",
            vec![QuotaAlertRule {
                threshold_percent: 80,
                enabled: true,
                channel: "email".to_string(),
                destination: "ops@example.com".to_string(),
                last_triggered_cycle: None,
                last_triggered_at: None,
            }],
        );

        let notifier = Arc::new(HttpWebhookAlertNotifier::new());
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
            "missing failed metric in prometheus output: {prom}"
        );
    }
}
