//! Adaptadores de infraestrutura de fila/outbox e amostragem de lag Kafka para `arkhe-ask`.

use crate::events::OutboxCycleError;
use async_trait::async_trait;
use std::{collections::HashMap, sync::Arc, time::Duration};

pub use crate::events::{
    compute_backoff_delay, compute_kafka_offset_lag, drain_outbox_worker, run_outbox_worker,
    sample_partition_lags, spawn_outbox_worker, OutboxWorkerConfig, PgKafkaOutboxBackend,
    PgKafkaOutboxDriver, SplitPgPools, SplitPgPoolsConfig,
};

/// Cursor lookup seam for computing Kafka consumer offset lag.
#[async_trait]
pub trait KafkaCursorStore: Send + Sync {
    /// Fetch all durable `(partition, next_offset)` cursors for `topic` in a single query.
    async fn fetch_topic_cursors(&self, topic: &str) -> Result<HashMap<i32, i64>, String>;
}

/// Per-partition Kafka high-watermark lookup seam for lag calculation.
#[async_trait]
pub trait KafkaPartitionOffsetClient: Send + Sync {
    /// Fetch the latest high-watermark offset (`OffsetAt::Latest`) for this partition.
    async fn latest_offset(&self) -> Result<i64, String>;
}

/// Lock-free aggregate Kafka offset lag snapshot shared between the outbox relay tick
/// and the background cadence lag sampler.
#[derive(Clone, Debug, Default)]
pub struct LagSnapshot {
    latest: Arc<std::sync::atomic::AtomicU64>,
}

impl LagSnapshot {
    pub fn new(initial: u64) -> Self {
        Self {
            latest: Arc::new(std::sync::atomic::AtomicU64::new(initial)),
        }
    }

    pub fn load(&self) -> u64 {
        self.latest.load(std::sync::atomic::Ordering::Acquire)
    }

    pub fn store(&self, lag: u64) {
        self.latest.store(lag, std::sync::atomic::Ordering::Release);
    }

    pub fn as_atomic(&self) -> &Arc<std::sync::atomic::AtomicU64> {
        &self.latest
    }
}

/// Scoped handle for a session-bound background Kafka partition lag sampler task.
///
/// Cancels and awaits the task deterministically on [`Self::stop`] and aborts it on
/// [`Drop`] so no sampler task can outlive its connected session or worker shutdown.
pub struct LagSamplerHandle {
    cancel: arkhe_supervisor::ShutdownTrigger,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl LagSamplerHandle {
    /// Spawns a scoped background lag sampler running `sample_fn` on `interval`.
    ///
    /// Sampler failures are logged with `tracing::warn!` and counted via
    /// `arkhe_outbox_lag_sample_retries_total` without affecting readiness or the
    /// active relay session.
    pub fn spawn<F, Fut>(
        interval: Duration,
        parent_shutdown: arkhe_supervisor::ShutdownToken,
        snapshot: LagSnapshot,
        sample_fn: F,
    ) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Result<u64, String>> + Send + 'static,
    {
        let (cancel, session_shutdown) = arkhe_supervisor::ShutdownToken::pair();
        let sleep_interval = interval.max(Duration::from_millis(1));
        let task = tokio::spawn(async move {
            loop {
                if session_shutdown.is_cancelled() || parent_shutdown.is_cancelled() {
                    break;
                }
                let sample_result = tokio::select! {
                    biased;
                    _ = session_shutdown.cancelled() => break,
                    _ = parent_shutdown.cancelled() => break,
                    res = sample_fn() => res,
                };
                match sample_result {
                    Ok(lag) => {
                        snapshot.store(lag);
                        crate::telemetry::record_kafka_consumer_offset_lag(lag);
                    }
                    Err(err) => {
                        crate::telemetry::record_outbox_lag_sample_retry();
                        tracing::warn!(
                            worker = "proof_outbox",
                            phase = "lag_sample",
                            error = %err,
                            "partition lag sample failed; keeping cached lag snapshot and relay session active"
                        );
                    }
                }
                tokio::select! {
                    biased;
                    _ = session_shutdown.cancelled() => break,
                    _ = parent_shutdown.cancelled() => break,
                    _ = tokio::time::sleep(sleep_interval) => {}
                }
            }
        });
        Self {
            cancel,
            task: Some(task),
        }
    }

    /// Deterministically cancels and awaits completion of the background sampler task.
    pub async fn stop(mut self) {
        self.cancel.trigger();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for LagSamplerHandle {
    fn drop(&mut self) {
        self.cancel.trigger();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Low-cardinality lag snapshot emitted after each successful outbox worker tick.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OutboxTickMetrics {
    pub pending_outbox_rows: u64,
    pub kafka_offset_lag: u64,
    pub quarantine_rows: u64,
}

/// Abstract driver for the supervised proof outbox relay/consumer loop.
#[async_trait]
pub trait OutboxWorkerDriver: Send + Sync {
    type Session: Send + Sync;

    async fn connect(&self) -> Result<Self::Session, String>;
    async fn tick(&self, session: &Self::Session) -> Result<OutboxTickMetrics, String>;

    async fn tick_classified(
        &self,
        session: &Self::Session,
    ) -> Result<OutboxTickMetrics, OutboxCycleError> {
        self.tick(session)
            .await
            .map_err(OutboxCycleError::from_message)
    }

    /// Optional session-scoped background lag sampler started when a session connects
    /// and deterministically stopped before session drop, reconnect, or shutdown.
    fn spawn_lag_sampler(
        &self,
        _session: &Self::Session,
        _shutdown: arkhe_supervisor::ShutdownToken,
    ) -> Option<LagSamplerHandle> {
        None
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct OutboxCycleMetrics {
    pub pending_rows: Option<u64>,
    pub consumer_lag: Option<u64>,
    pub quarantine_rows: Option<u64>,
}

#[async_trait]
pub trait OutboxWorkerBackend: Send + Sync + 'static {
    type Connection: Send + Sync;

    async fn connect(&self) -> Result<Self::Connection, String>;
    async fn run_cycle(&self, conn: &Self::Connection) -> Result<OutboxCycleMetrics, String>;

    async fn run_cycle_classified(
        &self,
        conn: &Self::Connection,
    ) -> Result<OutboxCycleMetrics, OutboxCycleError> {
        self.run_cycle(conn)
            .await
            .map_err(OutboxCycleError::from_message)
    }
}
