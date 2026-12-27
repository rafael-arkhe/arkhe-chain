//! Adaptadores de infraestrutura de fila/outbox e amostragem de lag Kafka para `arkhe-ask`.

use crate::events::{
    KafkaBus, OutboxCycleError, PgProofJournal, DEFAULT_OUTBOX_LAG_SAMPLE_INTERVAL,
    DEFAULT_OUTBOX_MAX_BATCH_SIZE,
};
use async_trait::async_trait;
use rskafka::client::partition::{OffsetAt, PartitionClient};
use sqlx::PgPool;
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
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

#[async_trait]
impl KafkaCursorStore for PgProofJournal {
    async fn fetch_topic_cursors(&self, topic: &str) -> Result<HashMap<i32, i64>, String> {
        let mut tx = self.pool.begin_system().await?;
        let rows: Vec<(i32, i64)> =
            sqlx::query_as("SELECT partition, next_offset FROM ask_kafka_cursors WHERE topic = $1")
                .bind(topic)
                .fetch_all(tx.conn())
                .await
                .map_err(|e| e.to_string())?;
        tx.commit().await?;
        Ok(rows.into_iter().collect())
    }
}

#[async_trait]
impl KafkaPartitionOffsetClient for PartitionClient {
    async fn latest_offset(&self) -> Result<i64, String> {
        self.get_offset(OffsetAt::Latest)
            .await
            .map_err(|e| e.to_string())
    }
}

/// Compute aggregate and per-partition non-negative Kafka offset lag for `topic`
/// by fetching all partition cursors in one query and running per-partition
/// `OffsetAt::Latest` RPCs concurrently with bounded concurrency and timeout.
pub async fn compute_kafka_offset_lag<C, P>(
    cursor_store: &C,
    topic: &str,
    partitions: &BTreeMap<i32, Arc<P>>,
    rpc_timeout: Duration,
    max_concurrency: usize,
) -> Result<u64, String>
where
    C: KafkaCursorStore + ?Sized,
    P: KafkaPartitionOffsetClient + 'static,
{
    if partitions.is_empty() {
        return Ok(0);
    }
    let cursors = cursor_store.fetch_topic_cursors(topic).await?;
    let semaphore = Arc::new(tokio::sync::Semaphore::new(max_concurrency.max(1)));
    let mut join_set = tokio::task::JoinSet::new();

    for (&partition_id, partition_client) in partitions {
        let next_offset = cursors.get(&partition_id).copied().unwrap_or(0);
        let client = Arc::clone(partition_client);
        let sem = Arc::clone(&semaphore);
        join_set.spawn(async move {
            let _permit = sem
                .acquire_owned()
                .await
                .map_err(|_| "Kafka offset semaphore closed".to_string())?;
            let latest = tokio::time::timeout(rpc_timeout, client.latest_offset())
                .await
                .map_err(|_| "Kafka latest offset timed out".to_string())??;
            let lag = latest.saturating_sub(next_offset).max(0) as u64;
            Ok::<(i32, u64), String>((partition_id, lag))
        });
    }

    let mut partition_lags = Vec::with_capacity(partitions.len());
    while let Some(joined) = join_set.join_next().await {
        let (partition_id, lag) =
            joined.map_err(|e| format!("Kafka latest offset task failed: {e}"))??;
        partition_lags.push((partition_id, lag));
    }
    partition_lags.sort_unstable_by_key(|&(partition_id, _)| partition_id);

    let mut total_lag = 0u64;
    for (partition_id, lag) in partition_lags {
        crate::telemetry::record_kafka_partition_offset_lag(partition_id, lag);
        total_lag = total_lag.saturating_add(lag);
    }
    Ok(total_lag)
}

/// Fan out per-partition `OffsetAt::Latest` fetches with bounded concurrency and compute
/// non-negative lag against durable `cursors`.
pub async fn sample_partition_lags<F, Fut>(
    partitions: impl IntoIterator<Item = i32>,
    cursors: &HashMap<i32, i64>,
    max_concurrency: usize,
    fetch_latest: F,
) -> Result<Vec<(i32, u64)>, String>
where
    F: Fn(i32) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<i64, String>> + Send + 'static,
{
    let semaphore = Arc::new(tokio::sync::Semaphore::new(max_concurrency.max(1)));
    let fetch_latest = Arc::new(fetch_latest);
    let mut join_set = tokio::task::JoinSet::new();

    for partition_id in partitions {
        let next_offset = cursors.get(&partition_id).copied().unwrap_or(0);
        let sem = Arc::clone(&semaphore);
        let fetch = Arc::clone(&fetch_latest);
        join_set.spawn(async move {
            let _permit = sem
                .acquire_owned()
                .await
                .map_err(|_| "lag sampler semaphore closed".to_string())?;
            let latest = fetch(partition_id).await?;
            let lag = latest.saturating_sub(next_offset).max(0) as u64;
            Ok::<(i32, u64), String>((partition_id, lag))
        });
    }

    let mut results = Vec::new();
    while let Some(joined) = join_set.join_next().await {
        let (partition_id, lag) = joined.map_err(|e| format!("lag sampler task failed: {e}"))??;
        results.push((partition_id, lag));
    }
    results.sort_unstable_by_key(|(partition_id, _)| *partition_id);
    Ok(results)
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

/// Production driver backed by [`PgProofJournal`] and [`KafkaBus`].
pub struct PgKafkaOutboxDriver {
    journal: Arc<PgProofJournal>,
    brokers: Vec<String>,
    topic: String,
    readiness_flag: Option<Arc<std::sync::atomic::AtomicBool>>,
    lag_snapshot: LagSnapshot,
    lag_sample_interval: Duration,
    max_batch_size: usize,
}

impl PgKafkaOutboxDriver {
    pub fn new(journal: Arc<PgProofJournal>, brokers: Vec<String>, topic: String) -> Self {
        let max_batch_size = journal.max_batch_size();
        Self {
            journal,
            brokers,
            topic,
            readiness_flag: None,
            lag_snapshot: LagSnapshot::default(),
            lag_sample_interval: DEFAULT_OUTBOX_LAG_SAMPLE_INTERVAL,
            max_batch_size,
        }
    }

    pub fn with_readiness_flag(mut self, flag: Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.readiness_flag = Some(flag);
        self
    }

    pub fn with_lag_sample_interval(mut self, interval: Duration) -> Self {
        self.lag_sample_interval = interval;
        self
    }

    pub fn with_lag_snapshot(mut self, snapshot: LagSnapshot) -> Self {
        self.lag_snapshot = snapshot;
        self
    }

    pub fn with_max_batch_size(mut self, max_batch_size: usize) -> Self {
        self.max_batch_size = max_batch_size.max(1);
        self
    }

    pub fn lag_snapshot(&self) -> LagSnapshot {
        self.lag_snapshot.clone()
    }

    fn set_ready(&self, ready: bool) {
        if let Some(flag) = &self.readiness_flag {
            flag.store(ready, std::sync::atomic::Ordering::Release);
        }
    }
}

#[async_trait]
impl OutboxWorkerDriver for PgKafkaOutboxDriver {
    type Session = Arc<KafkaBus>;

    async fn connect(&self) -> Result<Self::Session, String> {
        match KafkaBus::connect(self.brokers.clone(), self.topic.clone()).await {
            Ok(bus) => {
                self.set_ready(true);
                Ok(Arc::new(bus))
            }
            Err(err) => {
                self.set_ready(false);
                Err(err)
            }
        }
    }

    async fn tick(&self, bus: &Self::Session) -> Result<OutboxTickMetrics, String> {
        self.tick_classified(bus).await.map_err(|e| e.to_string())
    }

    async fn tick_classified(
        &self,
        bus: &Self::Session,
    ) -> Result<OutboxTickMetrics, OutboxCycleError> {
        let res: Result<OutboxTickMetrics, OutboxCycleError> = async {
            let batch_outcome = self
                .journal
                .relay_batch(bus.as_ref(), self.max_batch_size)
                .await
                .map_err(OutboxCycleError::transient)?;
            if let Some(first_failure) = batch_outcome.publish_errors.first() {
                return Err(OutboxCycleError::transient(first_failure.error.clone()));
            }
            self.journal
                .consume_once_batch(bus, self.max_batch_size)
                .await
                .map_err(OutboxCycleError::from_message)?;
            let pending_outbox_rows = self
                .journal
                .pending_outbox_count()
                .await
                .map_err(OutboxCycleError::transient)?;
            let kafka_offset_lag = self.lag_snapshot.load();
            let quarantine_rows = self
                .journal
                .quarantine_row_count()
                .await
                .map_err(OutboxCycleError::transient)?;
            Ok(OutboxTickMetrics {
                pending_outbox_rows,
                kafka_offset_lag,
                quarantine_rows,
            })
        }
        .await;
        self.set_ready(res.is_ok());
        res
    }

    fn spawn_lag_sampler(
        &self,
        bus: &Self::Session,
        shutdown: arkhe_supervisor::ShutdownToken,
    ) -> Option<LagSamplerHandle> {
        let journal = Arc::clone(&self.journal);
        let bus = Arc::clone(bus);
        let snapshot = self.lag_snapshot.clone();
        Some(LagSamplerHandle::spawn(
            self.lag_sample_interval,
            shutdown,
            snapshot,
            move || {
                let journal = Arc::clone(&journal);
                let bus = Arc::clone(&bus);
                async move { journal.kafka_offset_lag(&bus).await }
            },
        ))
    }
}

/// Run the proof outbox relay and consumer loop under [`arkhe_supervisor`] with
/// capped exponential backoff, structured `tracing` events, low-cardinality
/// Prometheus lag/retry metrics, fail-closed poison-pill latch, and graceful shutdown drain.
pub async fn run_outbox_worker<D: OutboxWorkerDriver>(
    driver: D,
    poll_interval: Duration,
    backoff: arkhe_supervisor::BackoffPolicy,
    shutdown: arkhe_supervisor::ShutdownToken,
) {
    let mut backoff_state = backoff.state();

    while !shutdown.is_cancelled() {
        match driver.connect().await {
            Ok(bus) => {
                tracing::info!(worker = "proof_outbox", "Kafka outbox session connected");
                let mut lag_sampler = driver.spawn_lag_sampler(&bus, shutdown.clone());
                while !shutdown.is_cancelled() {
                    match driver.tick_classified(&bus).await {
                        Ok(snapshot) => {
                            backoff_state.reset();
                            crate::telemetry::record_outbox_pending_rows(
                                snapshot.pending_outbox_rows,
                            );
                            crate::telemetry::record_kafka_consumer_offset_lag(
                                snapshot.kafka_offset_lag,
                            );
                            crate::telemetry::record_kafka_quarantine_rows(
                                snapshot.quarantine_rows,
                            );
                            if backoff.sleep_or_shutdown(poll_interval, &shutdown).await {
                                break;
                            }
                        }
                        Err(OutboxCycleError::PoisonPill { reason, detail }) => {
                            if let Some(sampler) = lag_sampler.take() {
                                sampler.stop().await;
                            }
                            crate::telemetry::record_kafka_poison_pill(reason.as_str());
                            crate::telemetry::set_kafka_consumer_halted(true);
                            tracing::error!(
                                worker = "proof_outbox",
                                reason = reason.as_str(),
                                error = %detail,
                                "permanent Kafka poison-pill error detected; latching consumer halted until operator intervention"
                            );
                            shutdown.cancelled().await;
                            tracing::info!(
                                worker = "proof_outbox",
                                "halted proof outbox worker drained cleanly on shutdown"
                            );
                            return;
                        }
                        Err(OutboxCycleError::Transient(err)) => {
                            if let Some(sampler) = lag_sampler.take() {
                                sampler.stop().await;
                            }
                            crate::telemetry::record_outbox_worker_retry("relay");
                            let delay = backoff_state.next_delay();
                            tracing::warn!(
                                worker = "proof_outbox",
                                phase = "relay",
                                attempt = backoff_state.attempts(),
                                backoff_ms = delay.as_millis() as u64,
                                error = %err,
                                "proof outbox tick failed; reconnecting with backoff"
                            );
                            if backoff.sleep_or_shutdown(delay, &shutdown).await {
                                return;
                            }
                            break;
                        }
                    }
                }
                if let Some(sampler) = lag_sampler.take() {
                    sampler.stop().await;
                }
            }
            Err(err) => {
                crate::telemetry::record_outbox_worker_retry("connect");
                let delay = backoff_state.next_delay();
                tracing::warn!(
                    worker = "proof_outbox",
                    phase = "connect",
                    attempt = backoff_state.attempts(),
                    backoff_ms = delay.as_millis() as u64,
                    error = %err,
                    "Kafka connect failed; retrying with backoff"
                );
                if backoff.sleep_or_shutdown(delay, &shutdown).await {
                    break;
                }
            }
        }
    }

    tracing::info!(
        worker = "proof_outbox",
        "proof outbox worker drained cleanly"
    );
}

/// Explicit PostgreSQL connection pool sizing and acquire timeouts separating
/// request-serving HTTP queries from background worker pools.
#[derive(Debug, Clone, Copy)]
pub struct SplitPgPoolsConfig {
    pub http_max_connections: u32,
    pub http_acquire_timeout: Duration,
    pub worker_max_connections: u32,
    pub worker_acquire_timeout: Duration,
}

impl Default for SplitPgPoolsConfig {
    fn default() -> Self {
        Self {
            http_max_connections: 10,
            http_acquire_timeout: Duration::from_secs(2),
            worker_max_connections: 5,
            worker_acquire_timeout: Duration::from_secs(5),
        }
    }
}

impl SplitPgPoolsConfig {
    pub fn from_env() -> Self {
        let mut cfg = Self::default();
        if let Ok(v) = std::env::var("ARKHE_ASK_HTTP_DB_MAX_CONNS") {
            if let Ok(n) = v.trim().parse::<u32>() {
                if n > 0 {
                    cfg.http_max_connections = n;
                }
            }
        }
        if let Ok(v) = std::env::var("ARKHE_ASK_HTTP_DB_ACQUIRE_TIMEOUT_MS") {
            if let Ok(ms) = v.trim().parse::<u64>() {
                if ms > 0 {
                    cfg.http_acquire_timeout = Duration::from_millis(ms);
                }
            }
        }
        if let Ok(v) = std::env::var("ARKHE_ASK_WORKER_DB_MAX_CONNS") {
            if let Ok(n) = v.trim().parse::<u32>() {
                if n > 0 {
                    cfg.worker_max_connections = n;
                }
            }
        }
        if let Ok(v) = std::env::var("ARKHE_ASK_WORKER_DB_ACQUIRE_TIMEOUT_MS") {
            if let Ok(ms) = v.trim().parse::<u64>() {
                if ms > 0 {
                    cfg.worker_acquire_timeout = Duration::from_millis(ms);
                }
            }
        }
        cfg
    }

    pub fn connect_options(
        &self,
        database_url: &str,
    ) -> Result<sqlx::postgres::PgConnectOptions, String> {
        crate::events::parse_pg_connect_options(
            database_url,
            crate::events::default_statement_cache_capacity(),
        )
        .map_err(|e| format!("invalid Postgres database URL: {e}"))
    }

    pub async fn connect(&self, database_url: &str) -> Result<SplitPgPools, String> {
        let connect_options = self.connect_options(database_url)?;
        let http = sqlx::postgres::PgPoolOptions::new()
            .max_connections(self.http_max_connections)
            .acquire_timeout(self.http_acquire_timeout)
            .connect_with(connect_options.clone())
            .await
            .map_err(|e| format!("HTTP Postgres pool connection failed: {e}"))?;
        let worker = sqlx::postgres::PgPoolOptions::new()
            .max_connections(self.worker_max_connections)
            .acquire_timeout(self.worker_acquire_timeout)
            .connect_with(connect_options)
            .await
            .map_err(|e| format!("worker Postgres pool connection failed: {e}"))?;
        crate::telemetry::record_db_pool_metrics("http", &http);
        crate::telemetry::record_db_pool_metrics("worker", &worker);
        Ok(SplitPgPools { http, worker })
    }
}

/// Isolated HTTP and worker PostgreSQL pools.
#[derive(Clone)]
pub struct SplitPgPools {
    pub http: PgPool,
    pub worker: PgPool,
}

#[derive(Debug, Clone, Copy)]
pub struct OutboxWorkerConfig {
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub idle_poll: Duration,
    pub drain_timeout: Duration,
    pub lag_sample_interval: Duration,
    pub max_batch_size: usize,
}

impl Default for OutboxWorkerConfig {
    fn default() -> Self {
        Self {
            initial_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(30),
            idle_poll: Duration::from_millis(250),
            drain_timeout: Duration::from_secs(10),
            lag_sample_interval: DEFAULT_OUTBOX_LAG_SAMPLE_INTERVAL,
            max_batch_size: DEFAULT_OUTBOX_MAX_BATCH_SIZE,
        }
    }
}

impl OutboxWorkerConfig {
    pub fn from_env() -> Self {
        Self::from_env_lookup(|name| std::env::var(name).ok())
    }

    pub(crate) fn from_env_lookup(mut lookup: impl FnMut(&str) -> Option<String>) -> Self {
        let mut cfg = Self::default();
        if let Some(ms) = lookup("ARKHE_OUTBOX_DRAIN_TIMEOUT_MS") {
            if let Ok(parsed) = ms.trim().parse::<u64>() {
                if parsed > 0 {
                    cfg.drain_timeout = Duration::from_millis(parsed);
                }
            }
        }
        if let Some(ms) = lookup("ARKHE_OUTBOX_LAG_SAMPLE_INTERVAL_MS") {
            if let Ok(parsed) = ms.trim().parse::<u64>() {
                if parsed > 0 {
                    cfg.lag_sample_interval = Duration::from_millis(parsed);
                }
            }
        }
        if let Some(sz) = lookup("ARKHE_OUTBOX_MAX_BATCH_SIZE") {
            if let Ok(parsed) = sz.trim().parse::<usize>() {
                if parsed > 0 {
                    cfg.max_batch_size = parsed;
                }
            }
        }
        cfg
    }
}

/// Computes capped exponential backoff with equal jitter in `[base / 2, base]`,
/// bounded above by `max_backoff`.
pub fn compute_backoff_delay(
    attempt: u32,
    initial: Duration,
    max_backoff: Duration,
    jitter_seed: u64,
) -> Duration {
    if initial.is_zero() || max_backoff.is_zero() {
        return Duration::ZERO;
    }
    let multiplier = 1u32.checked_shl(attempt.min(30)).unwrap_or(u32::MAX);
    let base = initial.saturating_mul(multiplier).min(max_backoff);
    let half_ns = (base.as_nanos() / 2) as u64;
    // SplitMix64 finalizer for low-overhead, dependency-free jitter.
    let mut z = jitter_seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    let jitter_ns = if half_ns == 0 { 0 } else { z % (half_ns + 1) };
    let total_ns = half_ns.saturating_add(jitter_ns);
    Duration::from_nanos(total_ns).min(max_backoff)
}

fn backoff_jitter_seed(attempt: u32) -> u64 {
    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    now_ns ^ ((attempt as u64).wrapping_mul(0x517C_C1B7_2722_0A95))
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

pub struct PgKafkaOutboxBackend {
    journal: Arc<PgProofJournal>,
    brokers: Vec<String>,
    topic: String,
    relay_ready: Option<Arc<std::sync::atomic::AtomicBool>>,
}

impl PgKafkaOutboxBackend {
    pub fn new(journal: Arc<PgProofJournal>, brokers: Vec<String>, topic: String) -> Self {
        Self {
            journal,
            brokers,
            topic,
            relay_ready: None,
        }
    }

    pub fn with_readiness_flag(mut self, relay_ready: Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.relay_ready = Some(relay_ready);
        self
    }
}

#[async_trait]
impl OutboxWorkerBackend for PgKafkaOutboxBackend {
    type Connection = KafkaBus;

    async fn connect(&self) -> Result<Self::Connection, String> {
        let res = KafkaBus::connect(self.brokers.clone(), self.topic.clone()).await;
        if res.is_err() {
            if let Some(flag) = &self.relay_ready {
                flag.store(false, std::sync::atomic::Ordering::Release);
            }
        }
        res
    }

    async fn run_cycle(&self, bus: &Self::Connection) -> Result<OutboxCycleMetrics, String> {
        self.run_cycle_classified(bus)
            .await
            .map_err(|e| e.to_string())
    }

    async fn run_cycle_classified(
        &self,
        bus: &Self::Connection,
    ) -> Result<OutboxCycleMetrics, OutboxCycleError> {
        let res: Result<OutboxCycleMetrics, OutboxCycleError> = async {
            self.journal
                .relay_once(bus)
                .await
                .map_err(OutboxCycleError::transient)?;
            self.journal
                .consume_once(bus)
                .await
                .map_err(OutboxCycleError::from_message)?;
            let pending = self
                .journal
                .pending_outbox_count()
                .await
                .map_err(OutboxCycleError::transient)?;
            let quarantine = self
                .journal
                .quarantine_row_count()
                .await
                .map_err(OutboxCycleError::transient)?;
            Ok(OutboxCycleMetrics {
                pending_rows: Some(pending),
                consumer_lag: None,
                quarantine_rows: Some(quarantine),
            })
        }
        .await;
        if let Some(flag) = &self.relay_ready {
            flag.store(res.is_ok(), std::sync::atomic::Ordering::Release);
        }
        res
    }
}

async fn sleep_or_shutdown(
    duration: Duration,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
) -> bool {
    if *shutdown.borrow() {
        return true;
    }
    tokio::select! {
        res = shutdown.changed() => res.is_err() || *shutdown.borrow(),
        _ = tokio::time::sleep(duration) => *shutdown.borrow(),
    }
}

async fn wait_for_shutdown(shutdown: &mut tokio::sync::watch::Receiver<bool>) {
    while !*shutdown.borrow() {
        if shutdown.changed().await.is_err() {
            break;
        }
    }
}

pub fn spawn_outbox_worker<B: OutboxWorkerBackend>(
    backend: Arc<B>,
    config: OutboxWorkerConfig,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut attempt: u32 = 0;
        loop {
            if *shutdown.borrow() {
                tracing::info!("proof outbox worker received shutdown signal");
                break;
            }
            match backend.connect().await {
                Ok(conn) => loop {
                    if *shutdown.borrow() {
                        tracing::info!("proof outbox worker stopping cleanly");
                        return;
                    }
                    match backend.run_cycle_classified(&conn).await {
                        Ok(cycle_metrics) => {
                            attempt = 0;
                            if let Some(pending) = cycle_metrics.pending_rows {
                                crate::telemetry::record_outbox_pending_rows(pending);
                            }
                            if let Some(lag) = cycle_metrics.consumer_lag {
                                crate::telemetry::record_kafka_consumer_offset_lag(lag);
                            }
                            if let Some(quarantine) = cycle_metrics.quarantine_rows {
                                crate::telemetry::record_kafka_quarantine_rows(quarantine);
                            }
                            if sleep_or_shutdown(config.idle_poll, &mut shutdown).await {
                                tracing::info!("proof outbox worker stopped during idle poll");
                                return;
                            }
                        }
                        Err(OutboxCycleError::PoisonPill { reason, detail }) => {
                            crate::telemetry::record_kafka_poison_pill(reason.as_str());
                            crate::telemetry::set_kafka_consumer_halted(true);
                            tracing::error!(
                                reason = reason.as_str(),
                                error = %detail,
                                "permanent Kafka poison-pill error detected; latching outbox worker halted until operator intervention"
                            );
                            wait_for_shutdown(&mut shutdown).await;
                            tracing::info!(
                                "halted proof outbox worker stopped cleanly on shutdown"
                            );
                            return;
                        }
                        Err(OutboxCycleError::Transient(err)) => {
                            crate::telemetry::record_outbox_worker_retry("cycle");
                            let delay = compute_backoff_delay(
                                attempt,
                                config.initial_backoff,
                                config.max_backoff,
                                backoff_jitter_seed(attempt),
                            );
                            attempt = attempt.saturating_add(1);
                            tracing::error!(
                                attempt,
                                backoff_ms = delay.as_millis() as u64,
                                error = %err,
                                "proof outbox worker cycle failed; reconnecting after backoff"
                            );
                            if sleep_or_shutdown(delay, &mut shutdown).await {
                                tracing::info!("proof outbox worker stopped during retry backoff");
                                return;
                            }
                            break;
                        }
                    }
                },
                Err(err) => {
                    crate::telemetry::record_outbox_worker_retry("connect");
                    let delay = compute_backoff_delay(
                        attempt,
                        config.initial_backoff,
                        config.max_backoff,
                        backoff_jitter_seed(attempt),
                    );
                    attempt = attempt.saturating_add(1);
                    tracing::warn!(
                        attempt,
                        backoff_ms = delay.as_millis() as u64,
                        error = %err,
                        "kafka connect failed; retrying with backoff"
                    );
                    if sleep_or_shutdown(delay, &mut shutdown).await {
                        tracing::info!("proof outbox worker stopped during connect backoff");
                        return;
                    }
                }
            }
        }
    })
}

/// Awaits the outbox worker until it exits or `timeout` elapses, aborting it on timeout.
/// Returns `true` if the worker drained cleanly before the timeout.
pub async fn drain_outbox_worker(handle: tokio::task::JoinHandle<()>, timeout: Duration) -> bool {
    let abort_handle = handle.abort_handle();
    match tokio::time::timeout(timeout, handle).await {
        Ok(Ok(())) => {
            tracing::info!("proof outbox worker drained cleanly");
            true
        }
        Ok(Err(join_err)) => {
            tracing::error!(
                error = %join_err,
                "proof outbox worker task terminated abnormally during drain"
            );
            false
        }
        Err(_) => {
            abort_handle.abort();
            tracing::warn!(
                timeout_ms = timeout.as_millis() as u64,
                "proof outbox worker drain timed out; task aborted"
            );
            false
        }
    }
}
