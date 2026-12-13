//! Background reconciliation and metering worker that discovers unsent
//! `billing_meter_events` rows from PostgreSQL via `arkhe_discover_unsent_meter_tenants`
//! (and in-memory `BillingLedger` for single-node/tests) and flushes them to
//! Stripe Meter Events using `arkhe_platform::build_stripe_usage_payload` with
//! exponential retry backoff.

use crate::billing_api::{self, StripeApiClient, StripeApiError};
use crate::cloud::MetricsRegistry;
use arkhe_platform::{
    build_stripe_usage_payload, BillingLedger, StripeBillingConfig, StripeUsagePayload,
};
use sqlx::PgPool;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;

/// Default upper bound on concurrent in-flight Stripe meter event API calls.
pub const DEFAULT_MAX_CONCURRENCY: usize = 16;

/// Cap concurrent database operations to protect the 5-connection `PgPool`.
const MAX_CONCURRENT_DB_OPS: usize = 2;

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

    /// Hint that a tenant has newly persisted meter events. PostgreSQL discovery
    /// is SQL-driven via `arkhe_discover_unsent_meter_tenants`, so this is a no-op
    /// retained for `MeterEventConsumer` compatibility.
    pub fn register_tenant(&self, _tenant_id: &str) {}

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
        //    submit Stripe meter events concurrently up to `max_concurrency`, and batch
        //    PostgreSQL sync updates into one `SET LOCAL app.tenant_id` transaction per tenant.
        if let Some(pool) = &self.pool {
            let db_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_DB_OPS));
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
                        let db_sem = Arc::clone(&db_sem);

                        tenant_tasks.spawn(async move {
                            let mut tenant_report = SyncPassReport::default();
                            let lock_conn = match billing_api::pg_try_acquire_tenant_sync_lock(
                                &pool,
                                &tenant_id,
                            )
                            .await
                            {
                                Ok(Some(conn)) => conn,
                                Ok(None) => {
                                    tracing::debug!(
                                        tenant_id = %tenant_id,
                                        "skipping tenant meter sync; another replica holds advisory lock"
                                    );
                                    return tenant_report;
                                }
                                Err(err) => {
                                    tracing::warn!(
                                        tenant_id = %tenant_id,
                                        error = %err,
                                        "failed to acquire advisory lock for tenant meter sync"
                                    );
                                    tenant_report.failed += 1;
                                    metrics.meter_sync_failed.fetch_add(1, Ordering::Relaxed);
                                    return tenant_report;
                                }
                            };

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
                                    billing_api::pg_release_tenant_sync_lock(lock_conn, &tenant_id)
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

                            billing_api::pg_release_tenant_sync_lock(lock_conn, &tenant_id).await;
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
