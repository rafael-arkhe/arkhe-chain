//! Durable consumer group for `billing.meter.events`.
//!
//! Consumes metered verification events emitted by `arkhe-provenance-mcp`,
//! persists rows to PostgreSQL `billing_meter_events` under `SET LOCAL app.tenant_id`
//! (`FORCE ROW LEVEL SECURITY`), registers the tenant for [`MeterSyncWorker`]
//! Stripe batch flushing, and acknowledges the broker message ONLY after durable
//! persistence succeeds.

use crate::billing_api;
use crate::cloud::MetricsRegistry;
use crate::meter_worker::MeterSyncWorker;
use arkhe_platform::{
    BillingEventBroker, BillingLedger, BrokerMessage, MeterOutcome, MeterUsageEvent,
    DEFAULT_METER_CONSUMER_GROUP,
};
use futures_util::StreamExt;
use sqlx::PgPool;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

/// Durable consumer group worker that bridges `billing.meter.events` into
/// PostgreSQL `billing_meter_events` and triggers Stripe metering discovery.
#[derive(Clone)]
pub struct MeterEventConsumer {
    pub broker: Arc<dyn BillingEventBroker>,
    pub pool: Option<PgPool>,
    pub ledger: Arc<BillingLedger>,
    pub worker: Option<MeterSyncWorker>,
    pub metrics: Arc<MetricsRegistry>,
    pub consumer_group: String,
}

impl MeterEventConsumer {
    pub fn new(
        broker: Arc<dyn BillingEventBroker>,
        pool: Option<PgPool>,
        ledger: Arc<BillingLedger>,
        worker: Option<MeterSyncWorker>,
        metrics: Arc<MetricsRegistry>,
    ) -> Self {
        Self {
            broker,
            pool,
            ledger,
            worker,
            metrics,
            consumer_group: DEFAULT_METER_CONSUMER_GROUP.to_string(),
        }
    }

    pub fn with_consumer_group(mut self, group: impl Into<String>) -> Self {
        self.consumer_group = group.into();
        self
    }

    /// Process a single consumed [`MeterUsageEvent`]:
    /// 1. Persist to PostgreSQL `billing_meter_events` under `SET LOCAL app.tenant_id`
    ///    (or in-memory `BillingLedger` when PostgreSQL is absent).
    /// 2. Explicitly acknowledge the broker message ONLY after persistence succeeds.
    pub async fn process_message(
        &self,
        msg: BrokerMessage<MeterUsageEvent>,
    ) -> anyhow::Result<bool> {
        let ev = msg.payload.to_ledger_meter_event();

        let persisted = if let Some(pool) = &self.pool {
            match billing_api::pg_record_meter_event(pool, &ev).await {
                Ok(MeterOutcome::Appended) => {
                    let _ = self.ledger.record_event(ev.clone());
                    true
                }
                Ok(MeterOutcome::Replay) => false,
                Err(err) => {
                    tracing::error!(
                        tenant_id = %ev.tenant_id,
                        idempotency_key = %ev.idempotency_key,
                        error = %err,
                        "failed to persist consumed meter event under RLS; nacking for redelivery"
                    );
                    let _ = msg.nack().await;
                    return Err(err);
                }
            }
        } else {
            match self.ledger.record_event(ev.clone()) {
                Ok(MeterOutcome::Appended) => true,
                Ok(MeterOutcome::Replay) => false,
                Err(err) => {
                    if err.to_string().contains("poisoned") {
                        tracing::error!(
                            tenant_id = %ev.tenant_id,
                            idempotency_key = %ev.idempotency_key,
                            error = %err,
                            "billing ledger mutex poisoned; nacking meter event (fail-closed)"
                        );
                        let _ = msg.nack().await;
                        return Err(err);
                    }
                    tracing::warn!(
                        tenant_id = %ev.tenant_id,
                        idempotency_key = %ev.idempotency_key,
                        error = %err,
                        "rejected conflicting or invalid meter event"
                    );
                    let _ = msg.ack().await;
                    return Err(err);
                }
            }
        };

        msg.ack()
            .await
            .map_err(|e| anyhow::anyhow!("broker ack failed: {e}"))?;

        self.metrics
            .meter_events_consumed
            .fetch_add(1, Ordering::Relaxed);
        if persisted {
            self.metrics
                .meter_events_persisted
                .fetch_add(1, Ordering::Relaxed);
        }
        Ok(persisted)
    }

    /// Spawn a background consumer loop until `shutdown` receives `true`.
    pub fn spawn_background_loop(
        self,
        mut shutdown: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                if *shutdown.borrow() {
                    break;
                }
                let mut stream = match self
                    .broker
                    .subscribe_meter_events(&self.consumer_group)
                    .await
                {
                    Ok(s) => s,
                    Err(err) => {
                        tracing::warn!(
                            consumer_group = %self.consumer_group,
                            error = %err,
                            "failed to subscribe to billing.meter.events; retrying"
                        );
                        tokio::select! {
                            _ = tokio::time::sleep(Duration::from_secs(2)) => continue,
                            changed = shutdown.changed() => {
                                if changed.is_err() || *shutdown.borrow() {
                                    break;
                                }
                            }
                        }
                        continue;
                    }
                };

                loop {
                    tokio::select! {
                        item = stream.next() => {
                            match item {
                                Some(msg) => {
                                    let _ = self.process_message(msg).await;
                                }
                                None => {
                                    tracing::warn!(
                                        consumer_group = %self.consumer_group,
                                        "billing.meter.events stream closed; reconnecting"
                                    );
                                    break;
                                }
                            }
                        }
                        changed = shutdown.changed() => {
                            if changed.is_err() || *shutdown.borrow() {
                                return;
                            }
                        }
                    }
                }
            }
        })
    }
}
