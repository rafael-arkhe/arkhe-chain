//! Background reconciliation and metering worker that discovers unsent
//! `billing_meter_events` rows from PostgreSQL via `arkhe_discover_unsent_meter_tenants`
//! (and in-memory `BillingLedger` for single-node/tests) and flushes them to
//! Stripe Meter Events using `arkhe_platform::build_stripe_usage_payload` with
//! exponential retry backoff.

use crate::billing_api::{
    self, StripeApiClient, StripeApiError,
};
use crate::cloud::MetricsRegistry;
use arkhe_platform::{
    build_stripe_usage_payload, BillingLedger, LedgerMeterEvent, StripeBillingConfig,
};
use sqlx::PgPool;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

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
        }
    }

    pub fn with_retry_policy(mut self, retry_policy: RetryPolicy) -> Self {
        self.retry_policy = retry_policy;
        self
    }

    /// Execute one flush pass across all unsent meter events.
    pub async fn flush_once(&self) -> SyncPassReport {
        let mut report = SyncPassReport::default();

        // 1. When PostgreSQL is attached, discover tenants with unsent rows via the
        //    controlled SQL discovery function (survives pod restarts with empty memory)
        //    and flush each tenant's rows under `SET LOCAL app.tenant_id`.
        if let Some(pool) = &self.pool {
            match billing_api::pg_discover_unsent_meter_tenants(pool, self.batch_size as i32).await
            {
                Ok(tenants) => {
                    for (tenant_id, stripe_customer_id) in tenants {
                        let lock_conn =
                            match billing_api::pg_try_acquire_tenant_sync_lock(pool, &tenant_id)
                                .await
                            {
                                Ok(Some(conn)) => conn,
                                Ok(None) => {
                                    tracing::debug!(
                                        tenant_id = %tenant_id,
                                        "skipping tenant meter sync; another replica holds advisory lock"
                                    );
                                    continue;
                                }
                                Err(err) => {
                                    tracing::warn!(
                                        tenant_id = %tenant_id,
                                        error = %err,
                                        "failed to acquire advisory lock for tenant meter sync"
                                    );
                                    report.failed += 1;
                                    self.metrics
                                        .meter_sync_failed
                                        .fetch_add(1, Ordering::Relaxed);
                                    continue;
                                }
                            };
                        match billing_api::pg_fetch_unsent_meter_events_for_tenant(
                            pool,
                            &tenant_id,
                            self.batch_size as i64,
                        )
                        .await
                        {
                            Ok(rows) => {
                                for ev in rows {
                                    self.flush_event(&ev, &stripe_customer_id, true, &mut report)
                                        .await;
                                }
                            }
                            Err(err) => {
                                tracing::warn!(
                                    tenant_id = %tenant_id,
                                    error = %err,
                                    "failed to fetch unsent billing_meter_events under RLS"
                                );
                                report.failed += 1;
                                self.metrics
                                    .meter_sync_failed
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        billing_api::pg_release_tenant_sync_lock(lock_conn, &tenant_id).await;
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
        for ev in mem_events {
            let Some(account) = self.ledger.get_account(&ev.tenant_id) else {
                report.skipped_no_account += 1;
                continue;
            };
            self.flush_event(&ev, &account.stripe_customer_id, false, &mut report)
                .await;
        }

        report
    }

    async fn flush_event(
        &self,
        ev: &LedgerMeterEvent,
        stripe_customer_id: &str,
        persist_db: bool,
        report: &mut SyncPassReport,
    ) {
        let payload = match build_stripe_usage_payload(&self.stripe_config, stripe_customer_id, ev)
        {
            Ok(p) => p,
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
                return;
            }
        };

        let mut attempt = 0u32;
        let max_attempts = self.retry_policy.max_attempts.max(1);
        loop {
            match self.stripe_client.send_meter_event(&payload).await {
                Ok(record_id) => {
                    if persist_db {
                        if let Some(pool) = &self.pool {
                            if let Err(err) = billing_api::pg_mark_meter_event_synced(
                                pool,
                                &ev.tenant_id,
                                &ev.idempotency_key,
                                &record_id,
                            )
                            .await
                            {
                                tracing::warn!(
                                    tenant_id = %ev.tenant_id,
                                    idempotency_key = %ev.idempotency_key,
                                    error = %err,
                                    "failed to persist stripe_usage_record_id in postgres"
                                );
                                report.failed += 1;
                                self.metrics
                                    .meter_sync_failed
                                    .fetch_add(1, Ordering::Relaxed);
                                return;
                            }
                        }
                        let _ = self.ledger.mark_meter_event_synced(
                            &ev.tenant_id,
                            &ev.idempotency_key,
                            &record_id,
                        );
                    } else if let Err(err) = self.ledger.mark_meter_event_synced(
                        &ev.tenant_id,
                        &ev.idempotency_key,
                        &record_id,
                    ) {
                        tracing::warn!(
                            tenant_id = %ev.tenant_id,
                            idempotency_key = %ev.idempotency_key,
                            error = %err,
                            "failed to mark meter event synced in ledger"
                        );
                        report.failed += 1;
                        self.metrics
                            .meter_sync_failed
                            .fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    report.flushed += 1;
                    self.metrics
                        .meter_sync_flushed
                        .fetch_add(1, Ordering::Relaxed);
                    return;
                }
                Err(StripeApiError {
                    retryable: true,
                    message,
                    status_code,
                }) if attempt + 1 < max_attempts => {
                    let delay = self.retry_policy.delay_for_attempt(attempt);
                    attempt += 1;
                    report.retries += 1;
                    self.metrics
                        .meter_sync_retries
                        .fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(
                        tenant_id = %ev.tenant_id,
                        idempotency_key = %ev.idempotency_key,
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
                        tenant_id = %ev.tenant_id,
                        idempotency_key = %ev.idempotency_key,
                        error = %err,
                        "stripe meter event submission failed permanently or exhausted retries"
                    );
                    report.failed += 1;
                    self.metrics
                        .meter_sync_failed
                        .fetch_add(1, Ordering::Relaxed);
                    return;
                }
            }
        }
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
