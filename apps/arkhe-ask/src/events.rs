//! At-least-once outbox transport with a durable idempotent proof projection.
//! No answer, query or claim text is sent to Kafka.
use crate::pipeline::CitationProof;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use std::{
    collections::BTreeMap,
    fmt,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub use crate::events_custody::{
    advance_batch_with_proofs, AnchorFrontier, AnchorHead, AskAnchorCustodyProof, AskCustodyConfig,
    EpochCustodyProof, MmrHead, VerifiedEvent,
};
pub use crate::events_outbox::{
    compute_backoff_delay, compute_kafka_offset_lag, drain_outbox_worker, run_outbox_worker,
    sample_partition_lags, spawn_outbox_worker, KafkaCursorStore, KafkaPartitionOffsetClient,
    LagSamplerHandle, LagSnapshot, OutboxCycleMetrics, OutboxTickMetrics, OutboxWorkerBackend,
    OutboxWorkerConfig, OutboxWorkerDriver, PgKafkaOutboxBackend, PgKafkaOutboxDriver,
    SplitPgPools, SplitPgPoolsConfig,
};
pub use crate::events_pg::{
    prefetch_partition_batches, prepare_candidates_ordered, AnchorBatchSqlExecutor,
    AnchoredEventRow, BatchCandidate, BatchPrepareConcurrency, BatchPrepareSqlExecutor,
    IndexedPreparedCandidate, OutboxBatchLookupRow, OutboxRelayStore, PartitionFetchClient,
    PgProofJournal, PrefetchedPartition, PreparedBatchLookup, ProofAnchorBatchLookupRow,
    SealedBatchSqlExecutor, TopicCursorBatchSqlExecutor, CLAIM_OUTBOX_BATCH_SQL,
    DEFAULT_BATCH_PREPARE_CONCURRENCY, ENSURE_TOPIC_CURSORS_BATCH_SQL,
    FETCH_TOPIC_CURSORS_BATCH_SQL, INSERT_CUSTODY_ANCHORS_BATCH_SQL,
    INSERT_PLAIN_ANCHORS_BATCH_SQL, MARK_EVENTS_SEALED_BATCH_SQL, MARK_OUTBOX_PUBLISHED_BATCH_SQL,
    MAX_BATCH_PREPARE_CONCURRENCY, RELEASE_OUTBOX_CLAIM_BATCH_SQL, SELECT_OUTBOX_BATCH_SQL,
    SELECT_PROOF_ANCHORS_BATCH_SQL,
};
pub use crate::events_saga::{
    publish_events_batched_by_partition, relay_batch_with_lease, run_saga_compensation_reconciler,
    select_partition_id, DlqPublisher, KafkaBus, PartitionProduceClient,
    SagaCompensationReconciler, DEFAULT_KAFKA_PUBLISH_BATCH_CONCURRENCY,
};

/// Default Postgres connection acquire timeout for both HTTP and worker pools.
pub const DEFAULT_PG_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(2);
/// Default maximum connections for the HTTP + `/readyz` Postgres pool.
pub const DEFAULT_HTTP_PG_MAX_CONNECTIONS: u32 = 5;
/// Default maximum connections for the isolated background outbox worker Postgres pool.
pub const DEFAULT_WORKER_PG_MAX_CONNECTIONS: u32 = 3;
/// Default SQLx prepared statement cache capacity (`0` for PgBouncer transaction pooling compatibility).
pub const DEFAULT_PG_STATEMENT_CACHE_CAPACITY: usize = 0;
/// Environment variable enabling PgBouncer transaction pooling compatibility (`statement_cache_capacity = 0`).
pub const ENV_PG_TRANSACTION_POOLING: &str = "ARKHE_PG_TRANSACTION_POOLING";
/// Default bounded timeout for external KMS, RFC 3161 TSA, and Rekor HTTP calls.
pub const DEFAULT_EXTERNAL_CLIENT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default lease duration held by an outbox relay worker while publishing to Kafka.
pub const DEFAULT_OUTBOX_LEASE_DURATION: Duration = Duration::from_secs(30);
/// Default maximum concurrent per-partition Kafka `OffsetAt::Latest` RPCs during lag checks.
pub const DEFAULT_KAFKA_OFFSET_LAG_CONCURRENCY: usize = 16;
/// Default per-partition timeout for Kafka `OffsetAt::Latest` RPCs during lag checks.
pub const DEFAULT_KAFKA_OFFSET_LAG_TIMEOUT: Duration = Duration::from_secs(10);
/// Default cadence for background Kafka partition lag sampling.
pub const DEFAULT_OUTBOX_LAG_SAMPLE_INTERVAL: Duration = Duration::from_secs(5);
/// Default maximum concurrency for per-partition `OffsetAt::Latest` RPC fan-out.
pub const DEFAULT_LAG_SAMPLE_CONCURRENCY: usize = 8;
/// Default maximum number of contiguous Kafka records batched into one epoch MMR checkpoint per tick.
pub const DEFAULT_OUTBOX_MAX_BATCH_SIZE: usize = 64;
/// Variável de ambiente para o intervalo (em segundos) de expurgo da quarentena Kafka.
pub const ENV_QUARANTINE_PURGE_INTERVAL_SECS: &str = "ARKHE_ASK_QUARANTINE_PURGE_INTERVAL_SECS";
/// Intervalo padrão (em segundos) do worker `kafka_quarantine_purger`.
pub const DEFAULT_QUARANTINE_PURGE_INTERVAL_SECS: u64 = 300;

/// Configuração fail-closed do worker periódico de expurgo da quarentena Kafka (`kafka_quarantine_purger`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuarantinePurgeConfig {
    interval: Duration,
}

impl Default for QuarantinePurgeConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(DEFAULT_QUARANTINE_PURGE_INTERVAL_SECS),
        }
    }
}

impl QuarantinePurgeConfig {
    /// Constrói uma configuração validada exigindo `interval > 0` (fail-closed).
    pub fn new(interval: Duration) -> Result<Self, String> {
        if interval.is_zero() {
            return Err(
                "FAIL_CLOSED: intervalo de expurgo da quarentena Kafka deve ser > 0".into(),
            );
        }
        Ok(Self { interval })
    }

    /// Retorna o intervalo validado entre varreduras de expurgo.
    pub fn interval(&self) -> Duration {
        self.interval
    }

    /// Carrega a configuração a partir de `ARKHE_ASK_QUARANTINE_PURGE_INTERVAL_SECS` (padrão 300s).
    ///
    /// Falha fechado (`Err`) caso a variável esteja vazia, não numérica ou `<= 0`.
    pub fn from_env() -> Result<Self, String> {
        Self::from_env_lookup(|name| std::env::var(name).ok())
    }

    pub(crate) fn from_env_lookup(
        mut lookup: impl FnMut(&str) -> Option<String>,
    ) -> Result<Self, String> {
        let Some(raw) = lookup(ENV_QUARANTINE_PURGE_INTERVAL_SECS) else {
            return Ok(Self::default());
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(format!(
                "FAIL_CLOSED: {ENV_QUARANTINE_PURGE_INTERVAL_SECS} não pode ser vazio; informe um inteiro > 0"
            ));
        }
        let secs = trimmed.parse::<i64>().map_err(|_| {
            format!(
                "FAIL_CLOSED: {ENV_QUARANTINE_PURGE_INTERVAL_SECS} inválido ('{trimmed}'); informe um inteiro > 0"
            )
        })?;
        if secs <= 0 {
            return Err(format!(
                "FAIL_CLOSED: {ENV_QUARANTINE_PURGE_INTERVAL_SECS} deve ser > 0; recebido {secs}"
            ));
        }
        Self::new(Duration::from_secs(secs as u64))
    }
}

/// Executa o loop periódico de expurgo de payloads expirados na quarentena Kafka sob o supervisor.
pub async fn run_quarantine_purge_loop(
    journal: Arc<PgProofJournal>,
    config: QuarantinePurgeConfig,
    shutdown: arkhe_supervisor::ShutdownToken,
) {
    let interval = config.interval();
    tracing::info!(
        worker = "kafka_quarantine_purger",
        interval_secs = interval.as_secs(),
        interval_ms = interval.as_millis() as u64,
        "worker periódico de expurgo da quarentena Kafka iniciado"
    );

    while !shutdown.is_cancelled() {
        let now_unix_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0);

        let purge_res = tokio::select! {
            biased;
            _ = shutdown.cancelled() => break,
            res = journal.purge_expired_quarantine(now_unix_secs) => res,
        };

        match purge_res {
            Ok(purged_rows) => {
                tracing::info!(
                    worker = "kafka_quarantine_purger",
                    purged_rows,
                    now_unix_secs,
                    "varredura de expurgo da quarentena Kafka concluída"
                );
                let remaining_res = tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => break,
                    res = journal.quarantine_row_count() => res,
                };
                if let Ok(remaining_rows) = remaining_res {
                    crate::telemetry::record_kafka_quarantine_rows(remaining_rows);
                }
            }
            Err(err) => {
                tracing::warn!(
                    worker = "kafka_quarantine_purger",
                    now_unix_secs,
                    error = %err,
                    "falha na varredura de expurgo da quarentena Kafka; nova tentativa no próximo intervalo"
                );
            }
        }

        tokio::select! {
            biased;
            _ = shutdown.cancelled() => break,
            _ = tokio::time::sleep(interval) => {}
        }
    }

    tracing::info!(
        worker = "kafka_quarantine_purger",
        "worker periódico de expurgo da quarentena Kafka encerrado com sucesso"
    );
}

fn parse_env_u32(name: &str) -> Option<u32> {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|&n| n > 0)
}

fn parse_env_usize_allow_zero(name: &str) -> Option<usize> {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
}

fn parse_env_duration_ms(name: &str) -> Option<Duration> {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&ms| ms > 0)
        .map(Duration::from_millis)
}

/// Returns `true` when `ARKHE_PG_TRANSACTION_POOLING` is set to `"true"` or `"1"` (case-insensitive).
pub fn pg_transaction_pooling_enabled() -> bool {
    std::env::var(ENV_PG_TRANSACTION_POOLING)
        .ok()
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1"))
        .unwrap_or(false)
}

/// Returns `0` when `ARKHE_PG_TRANSACTION_POOLING=true` (required for PgBouncer `pool_mode = transaction`),
/// otherwise [`DEFAULT_PG_STATEMENT_CACHE_CAPACITY`].
pub fn default_statement_cache_capacity() -> usize {
    if pg_transaction_pooling_enabled() {
        0
    } else {
        DEFAULT_PG_STATEMENT_CACHE_CAPACITY
    }
}

/// Parses `database_url` into [`sqlx::postgres::PgConnectOptions`] applying the configured
/// `statement_cache_capacity`.
pub fn parse_pg_connect_options(
    database_url: &str,
    statement_cache_capacity: usize,
) -> Result<sqlx::postgres::PgConnectOptions, sqlx::Error> {
    let opts: sqlx::postgres::PgConnectOptions = database_url.parse()?;
    Ok(opts.statement_cache_capacity(statement_cache_capacity))
}

/// Resolve a bounded timeout for an external custody/transparency client from environment variables.
pub fn external_client_timeout(specific_env: &str) -> Duration {
    parse_env_duration_ms(specific_env)
        .or_else(|| parse_env_duration_ms("ARKHE_ASK_EXTERNAL_TIMEOUT_MS"))
        .unwrap_or(DEFAULT_EXTERNAL_CLIENT_TIMEOUT)
}

/// Configuration for the isolated HTTP/readiness and background worker Postgres pools.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PgPoolConfig {
    pub http_max_connections: u32,
    pub http_acquire_timeout: Duration,
    pub worker_max_connections: u32,
    pub worker_acquire_timeout: Duration,
    pub statement_cache_capacity: usize,
}

impl Default for PgPoolConfig {
    fn default() -> Self {
        Self {
            http_max_connections: DEFAULT_HTTP_PG_MAX_CONNECTIONS,
            http_acquire_timeout: DEFAULT_PG_ACQUIRE_TIMEOUT,
            worker_max_connections: DEFAULT_WORKER_PG_MAX_CONNECTIONS,
            worker_acquire_timeout: DEFAULT_PG_ACQUIRE_TIMEOUT,
            statement_cache_capacity: DEFAULT_PG_STATEMENT_CACHE_CAPACITY,
        }
    }
}

impl PgPoolConfig {
    pub fn from_env() -> Self {
        let shared_timeout = parse_env_duration_ms("ARKHE_PG_ACQUIRE_TIMEOUT_MS")
            .unwrap_or(DEFAULT_PG_ACQUIRE_TIMEOUT);
        Self {
            http_max_connections: parse_env_u32("ARKHE_HTTP_PG_MAX_CONNECTIONS")
                .unwrap_or(DEFAULT_HTTP_PG_MAX_CONNECTIONS),
            http_acquire_timeout: parse_env_duration_ms("ARKHE_HTTP_PG_ACQUIRE_TIMEOUT_MS")
                .unwrap_or(shared_timeout),
            worker_max_connections: parse_env_u32("ARKHE_WORKER_PG_MAX_CONNECTIONS")
                .unwrap_or(DEFAULT_WORKER_PG_MAX_CONNECTIONS),
            worker_acquire_timeout: parse_env_duration_ms("ARKHE_WORKER_PG_ACQUIRE_TIMEOUT_MS")
                .unwrap_or(shared_timeout),
            statement_cache_capacity: if pg_transaction_pooling_enabled() {
                0
            } else {
                parse_env_usize_allow_zero("ARKHE_PG_STATEMENT_CACHE_CAPACITY")
                    .unwrap_or_else(default_statement_cache_capacity)
            },
        }
    }

    pub fn connect_options(
        &self,
        database_url: &str,
    ) -> Result<sqlx::postgres::PgConnectOptions, sqlx::Error> {
        Ok(database_url
            .parse::<sqlx::postgres::PgConnectOptions>()?
            .statement_cache_capacity(self.statement_cache_capacity))
    }

    pub fn http_pool_options(&self) -> sqlx::postgres::PgPoolOptions {
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(self.http_max_connections)
            .acquire_timeout(self.http_acquire_timeout)
    }

    pub fn worker_pool_options(&self) -> sqlx::postgres::PgPoolOptions {
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(self.worker_max_connections)
            .acquire_timeout(self.worker_acquire_timeout)
    }

    pub async fn connect_http(&self, database_url: &str) -> Result<PgPool, sqlx::Error> {
        let connect_options = self.connect_options(database_url)?;
        self.http_pool_options().connect_with(connect_options).await
    }

    pub async fn connect_worker(&self, database_url: &str) -> Result<PgPool, sqlx::Error> {
        let connect_options = self.connect_options(database_url)?;
        self.worker_pool_options()
            .connect_with(connect_options)
            .await
    }
}

/// Configurable PostgreSQL connection pool sizing, acquire timeout, and
/// prepared statement cache capacity (defaults to `0` for PgBouncer
/// transaction pooling compatibility).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DbPoolConfig {
    pub max_connections: u32,
    pub acquire_timeout: Duration,
    pub statement_cache_capacity: usize,
}

impl DbPoolConfig {
    pub fn http_default() -> Self {
        Self {
            max_connections: 10,
            acquire_timeout: Duration::from_secs(2),
            statement_cache_capacity: DEFAULT_PG_STATEMENT_CACHE_CAPACITY,
        }
    }

    pub fn worker_default() -> Self {
        Self {
            max_connections: 4,
            acquire_timeout: Duration::from_secs(5),
            statement_cache_capacity: DEFAULT_PG_STATEMENT_CACHE_CAPACITY,
        }
    }

    pub fn http_from_env() -> Self {
        Self::from_env_vars(
            "ARKHE_ASK_HTTP_DB_MAX_CONNECTIONS",
            "ARKHE_ASK_HTTP_DB_ACQUIRE_TIMEOUT_MS",
            Self::http_default(),
        )
    }

    pub fn worker_from_env() -> Self {
        Self::from_env_vars(
            "ARKHE_ASK_WORKER_DB_MAX_CONNECTIONS",
            "ARKHE_ASK_WORKER_DB_ACQUIRE_TIMEOUT_MS",
            Self::worker_default(),
        )
    }

    fn from_env_vars(max_var: &str, timeout_var: &str, default: Self) -> Self {
        let max_connections = std::env::var(max_var)
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(default.max_connections);
        let acquire_timeout = std::env::var(timeout_var)
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&ms| ms > 0)
            .map(Duration::from_millis)
            .unwrap_or(default.acquire_timeout);
        let statement_cache_capacity = if pg_transaction_pooling_enabled() {
            0
        } else {
            parse_env_usize_allow_zero("ARKHE_ASK_DB_STATEMENT_CACHE_CAPACITY")
                .unwrap_or(default.statement_cache_capacity)
        };
        Self {
            max_connections,
            acquire_timeout,
            statement_cache_capacity,
        }
    }

    pub const fn with_statement_cache_capacity(mut self, statement_cache_capacity: usize) -> Self {
        self.statement_cache_capacity = statement_cache_capacity;
        self
    }

    pub fn connect_options(
        self,
        database_url: &str,
    ) -> Result<sqlx::postgres::PgConnectOptions, sqlx::Error> {
        Ok(database_url
            .parse::<sqlx::postgres::PgConnectOptions>()?
            .statement_cache_capacity(self.statement_cache_capacity))
    }

    pub fn options(self) -> sqlx::postgres::PgPoolOptions {
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(self.max_connections)
            .acquire_timeout(self.acquire_timeout)
    }

    pub async fn connect(self, database_url: &str) -> Result<PgPool, sqlx::Error> {
        let connect_options = self.connect_options(database_url)?;
        self.options().connect_with(connect_options).await
    }
}

/// Low-cardinality classification of permanent Kafka poison-pill errors.
/// Never carries tenant IDs, event IDs, or raw payloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoisonPillReason {
    Tombstone,
    InvalidJson,
    KeyMismatch,
    InvalidEvent,
    UnadmittedEvent,
    AnchorCollision,
}

impl PoisonPillReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tombstone => "tombstone",
            Self::InvalidJson => "invalid_json",
            Self::KeyMismatch => "key_mismatch",
            Self::InvalidEvent => "invalid_event",
            Self::UnadmittedEvent => "unadmitted_event",
            Self::AnchorCollision => "anchor_collision",
        }
    }

    /// Diagnostic reason token emitted in `<topic>.dlq` headers and `arkhe_kafka_dlq_published_total`.
    pub const fn dlq_reason(self) -> &'static str {
        match self {
            Self::Tombstone => "tombstone",
            Self::InvalidJson => "malformed_json",
            Self::KeyMismatch => "key_mismatch",
            Self::InvalidEvent => "invalid_event",
            Self::UnadmittedEvent => "unadmitted_outbox",
            Self::AnchorCollision => "anchor_collision",
        }
    }
}

/// Classification of errors produced during outbox consumption and anchoring.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutboxCycleError {
    /// Recoverable database, network, broker, or external service failure.
    Transient(String),
    /// Permanent malformed or unauthorized Kafka record requiring operator intervention.
    PoisonPill {
        reason: PoisonPillReason,
        detail: String,
    },
}

impl OutboxCycleError {
    pub fn transient(detail: impl Into<String>) -> Self {
        Self::Transient(detail.into())
    }

    pub fn poison_pill(reason: PoisonPillReason, detail: impl Into<String>) -> Self {
        Self::PoisonPill {
            reason,
            detail: detail.into(),
        }
    }

    pub fn poison_pill_reason(&self) -> Option<PoisonPillReason> {
        match self {
            Self::PoisonPill { reason, .. } => Some(*reason),
            Self::Transient(_) => None,
        }
    }

    /// Fallback classifier for legacy `Result<_, String>` backends.
    pub fn from_message(msg: String) -> Self {
        if msg.contains("Kafka tombstone is not a proof event") {
            Self::poison_pill(PoisonPillReason::Tombstone, msg)
        } else if msg.contains("Kafka key and event id differ") {
            Self::poison_pill(PoisonPillReason::KeyMismatch, msg)
        } else if msg.contains("Kafka event is not admitted by the verified outbox") {
            Self::poison_pill(PoisonPillReason::UnadmittedEvent, msg)
        } else if msg.contains("anchor id collision") {
            Self::poison_pill(PoisonPillReason::AnchorCollision, msg)
        } else {
            Self::Transient(msg)
        }
    }
}

impl fmt::Display for OutboxCycleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transient(detail) => f.write_str(detail),
            Self::PoisonPill { reason, detail } => {
                write!(f, "poison_pill({}): {}", reason.as_str(), detail)
            }
        }
    }
}

impl std::error::Error for OutboxCycleError {}

impl From<String> for OutboxCycleError {
    fn from(value: String) -> Self {
        Self::Transient(value)
    }
}

impl From<&str> for OutboxCycleError {
    fn from(value: &str) -> Self {
        Self::Transient(value.to_string())
    }
}

/// Classification of per-record consumption failures into permanent poison pills
/// (quarantined atomically with cursor advance) vs transient infrastructure failures
/// (retried with backoff without advancing the cursor).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsumeRecordError {
    Permanent {
        reason: PoisonPillReason,
        detail: String,
    },
    Transient(String),
}

/// Parse and structurally validate a raw Kafka record into a [`VerifiedEvent`],
/// classifying malformed payloads, tombstones, key mismatches, and invalid events
/// as permanent poison-pill errors.
pub fn parse_kafka_record(
    record: &rskafka::record::RecordAndOffset,
) -> Result<VerifiedEvent, ConsumeRecordError> {
    let raw = record
        .record
        .value
        .as_ref()
        .ok_or_else(|| ConsumeRecordError::Permanent {
            reason: PoisonPillReason::Tombstone,
            detail: "Kafka tombstone is not a proof event".into(),
        })?;
    let event: VerifiedEvent =
        serde_json::from_slice(raw).map_err(|e| ConsumeRecordError::Permanent {
            reason: PoisonPillReason::InvalidJson,
            detail: format!("invalid VerifiedEvent JSON: {e}"),
        })?;
    if record.record.key.as_deref() != Some(event.event_id.as_bytes()) {
        return Err(ConsumeRecordError::Permanent {
            reason: PoisonPillReason::KeyMismatch,
            detail: "Kafka key and event id differ".into(),
        });
    }
    event
        .envelope()
        .map_err(|e| ConsumeRecordError::Permanent {
            reason: PoisonPillReason::InvalidEvent,
            detail: e,
        })?;
    Ok(event)
}

/// Marcador determinístico usado na redação de cabeçalhos sensíveis em `ask_kafka_quarantine`.
pub const REDACTED_KAFKA_HEADER_VALUE: &str = "[REDACTED]";

fn is_sensitive_kafka_header(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "authorization" | "proxy-authorization" | "cookie" | "set-cookie" | "x-api-key"
    )
}

pub fn serialize_kafka_headers(headers: &BTreeMap<String, Vec<u8>>) -> serde_json::Value {
    let mut map = serde_json::Map::with_capacity(headers.len());
    for (k, v) in headers {
        let val = if is_sensitive_kafka_header(k) {
            serde_json::Value::String(REDACTED_KAFKA_HEADER_VALUE.to_owned())
        } else {
            match String::from_utf8(v.clone()) {
                Ok(s) => serde_json::Value::String(s),
                Err(_) => serde_json::Value::String(format!("hex:{}", hex::encode(v))),
            }
        };
        map.insert(k.clone(), val);
    }
    serde_json::Value::Object(map)
}

/// Estados explícitos da máquina de estados Saga entre `arkhe-ask`, `arkhe-custody` e âncoras.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SagaState {
    PendingCustody,
    CustodyCommitted,
    Anchored,
    CompensationRequired,
    Compensated,
}

impl SagaState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PendingCustody => "pending_custody",
            Self::CustodyCommitted => "custody_committed",
            Self::Anchored => "anchored",
            Self::CompensationRequired => "compensation_required",
            Self::Compensated => "compensated",
        }
    }
}

impl std::fmt::Display for SagaState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for SagaState {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pending_custody" => Ok(Self::PendingCustody),
            "custody_committed" => Ok(Self::CustodyCommitted),
            "anchored" => Ok(Self::Anchored),
            "compensation_required" => Ok(Self::CompensationRequired),
            "compensated" => Ok(Self::Compensated),
            other => Err(format!("estado Saga inválido: {other}")),
        }
    }
}

/// Estado Saga canônico elegível para publicação no Kafka a partir de `ask_verified_outbox`.
///
/// Invariante SQL de publicação no Kafka: `claim_next_pending` deve reivindicar **apenas**
/// linhas com `saga_state = 'custody_committed'` (`SagaState::CustodyCommitted`), impedindo
/// a publicação de eventos em `pending_custody`, `compensation_required` ou `compensated`.
pub const SAGA_RELAY_ELIGIBLE_STATE: SagaState = SagaState::CustodyCommitted;

/// Contador Prometheus de tentativas de re-execução de compensação Saga em `arkhe-ask`.
pub const SAGA_COMPENSATION_RETRIES_METRIC: &str = "arkhe_ask_saga_compensation_retries_total";

/// Gauge Prometheus de linhas atualmente em `saga_state = 'compensation_required'` em `arkhe-ask`.
pub const SAGA_COMPENSATION_PENDING_METRIC: &str = "arkhe_ask_saga_compensation_pending";

/// Contador Prometheus de falhas ao persistir transições da máquina de estados Saga no outbox.
pub const SAGA_PERSISTENCE_ERRORS_METRIC: &str = "arkhe_ask_saga_persistence_errors_total";

fn describe_saga_reconciler_metrics() {
    let _ = arkhe_observability::prometheus_handle();
    static DESCRIBED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    DESCRIBED.get_or_init(|| {
        metrics::describe_counter!(
            SAGA_COMPENSATION_RETRIES_METRIC,
            "Total de tentativas de reconciliação/re-execução de compensação Saga em arkhe-ask"
        );
        metrics::describe_gauge!(
            SAGA_COMPENSATION_PENDING_METRIC,
            "Quantidade atual de linhas em saga_state = 'compensation_required' aguardando reconciliação"
        );
        metrics::describe_counter!(
            SAGA_PERSISTENCE_ERRORS_METRIC,
            "Total de falhas ao persistir transições da máquina de estados Saga em ask_verified_outbox"
        );
    });
}

/// Incrementa o contador Prometheus `arkhe_ask_saga_compensation_retries_total{outcome}`.
pub fn record_saga_compensation_retry(outcome: &'static str) {
    describe_saga_reconciler_metrics();
    metrics::counter!(SAGA_COMPENSATION_RETRIES_METRIC, "outcome" => outcome).increment(1);
}

/// Atualiza o gauge Prometheus `arkhe_ask_saga_compensation_pending`.
pub fn record_saga_compensation_pending(pending: u64) {
    describe_saga_reconciler_metrics();
    metrics::gauge!(SAGA_COMPENSATION_PENDING_METRIC).set(pending as f64);
}

/// Registra falha de persistência de transição da máquina de estados Saga no outbox.
pub fn record_saga_persistence_error(stage: &'static str, target_state: SagaState) {
    describe_saga_reconciler_metrics();
    metrics::counter!(
        SAGA_PERSISTENCE_ERRORS_METRIC,
        "stage" => stage,
        "target_state" => target_state.as_str(),
    )
    .increment(1);
    arkhe_observability::record_saga_compensation(stage, "saga_transition_persist_failed");
}

/// Evento reivindicado de `ask_verified_outbox` sob lease limitado para publicação no Kafka.
#[derive(Debug, Clone)]
pub struct ClaimedOutboxEvent {
    pub event_id: String,
    pub payload: serde_json::Value,
    pub trace_context: serde_json::Value,
}

/// Linha de `ask_verified_outbox` em `saga_state = 'compensation_required'` reivindicada
/// sob lease limitado (`FOR UPDATE SKIP LOCKED`) pelo reconciliador periódico de Saga.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SagaCompensationCandidate {
    pub event_id: String,
    pub tenant_id: String,
    pub saga_id: String,
    pub custody_receipt_id: Option<String>,
    pub compensation_reason: String,
    pub claim_token: String,
}

/// Resultado de um ciclo único do reconciliador periódico de compensação Saga.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SagaCompensationCycleOutcome {
    /// Nenhuma linha elegível em `compensation_required` encontrada neste ciclo.
    Idle,
    /// Compensação concluída e linha promovida para `saga_state = 'compensated'`.
    Reconciled,
    /// Tentativa falhou e a linha permaneceu em `compensation_required` com backoff agendado.
    RetryScheduled,
}

/// Configuração do worker periódico de reconciliação de compensações Saga.
#[derive(Debug, Clone, Copy)]
pub struct SagaReconcilerConfig {
    pub poll_interval: Duration,
    pub lease_duration: Duration,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
}

impl Default for SagaReconcilerConfig {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_secs(5),
            lease_duration: DEFAULT_OUTBOX_LEASE_DURATION,
            initial_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(60),
        }
    }
}

/// Contrato de compensação semântica idempotente vinculado à chave ponta a ponta
/// `saga_id = commitment_digest_hex`.
#[async_trait]
pub trait SagaCompensator: Send + Sync {
    async fn compensate(
        &self,
        tenant_id: &str,
        saga_id: &str,
        custody_receipt_id: &str,
        stage: &str,
        reason: &str,
    ) -> Result<arkhe_custody::bundle::CustodyCompensateResponse, String>;
}

/// Contrato de persistência para reivindicação, backoff e promoção de linhas em
/// `saga_state = 'compensation_required'` durante a reconciliação periódica da Saga.
#[async_trait]
pub trait SagaCompensationStore: Send + Sync {
    /// Reivindica a próxima linha em `saga_state = 'compensation_required'` cujo lease
    /// esteja ausente ou expirado usando `FOR UPDATE SKIP LOCKED`.
    async fn claim_next_compensation_required(
        &self,
        claim_token: &str,
        lease_duration: Duration,
    ) -> Result<Option<SagaCompensationCandidate>, String>;

    /// Promove a linha reivindicada para `saga_state = 'compensated'`, liberando o lease
    /// somente se `claim_token` ainda pertencer ao worker atual.
    async fn mark_saga_compensated(
        &self,
        candidate: &SagaCompensationCandidate,
    ) -> Result<bool, String>;

    /// Mantém a linha em `saga_state = 'compensation_required'` e agenda backoff
    /// via `claimed_until = now() + retry_after` para nova tentativa posterior.
    async fn defer_saga_compensation(
        &self,
        candidate: &SagaCompensationCandidate,
        retry_after: Duration,
        reason: &str,
    ) -> Result<(), String>;

    /// Conta quantas linhas permanecem em `saga_state = 'compensation_required'`.
    async fn pending_saga_compensation_count(&self) -> Result<u64, String>;
}

#[async_trait]
pub trait ProofJournal: Send + Sync {
    async fn record(&self, proof: &CitationProof) -> Result<String, String>;

    /// Durable persistence with optional cryptographic custody sealing.
    /// Default implementation delegates to [`Self::record`] and returns `Ok(None)`.
    async fn record_with_custody(
        &self,
        proof: &CitationProof,
    ) -> Result<Option<AskAnchorCustodyProof>, String> {
        self.record(proof).await?;
        Ok(None)
    }

    /// Durable persistence returning both the deterministic receipt ID and optional
    /// synchronous custody proof in a single operation.
    async fn record_with_receipt_and_custody(
        &self,
        proof: &CitationProof,
    ) -> Result<(String, Option<AskAnchorCustodyProof>), String> {
        let receipt_id = self.record(proof).await?;
        Ok((receipt_id, None))
    }

    /// Persiste a intenção no outbox já associada ao `saga_id` em estado `PendingCustody`
    /// antes da chamada externa `custody.commit`, garantindo ordem outbox-first fail-closed.
    async fn record_pending_saga_with_receipt(
        &self,
        proof: &CitationProof,
        saga_id: &str,
    ) -> Result<(String, Option<AskAnchorCustodyProof>), String> {
        let (receipt_id, custody_proof) = self.record_with_receipt_and_custody(proof).await?;
        if !receipt_id.is_empty() {
            self.record_saga_transition(
                &proof.tenant_id,
                &receipt_id,
                saga_id,
                SagaState::PendingCustody,
                None,
                None,
            )
            .await?;
        }
        Ok((receipt_id, custody_proof))
    }

    /// Atualiza o estado da máquina de estados Saga no outbox para o evento informado,
    /// vinculando `saga_id = commitment_digest_hex`, `custody_receipt_id` e motivo de compensação.
    async fn record_saga_transition(
        &self,
        _tenant_id: &str,
        _event_id: &str,
        _saga_id: &str,
        _state: SagaState,
        _custody_receipt_id: Option<&str>,
        _compensation_reason: Option<&str>,
    ) -> Result<(), String> {
        Ok(())
    }
}

/// In-memory synchronous custody journal backed by [`AskCustodyConfig`] and an optional
/// [`arkhe_chain::RekorSubmitter`]. Seals custody proofs synchronously during `/v1/ask`
/// without requiring Kafka or an external database daemon.
pub struct InMemoryCustodyJournal {
    custody: Arc<AskCustodyConfig>,
    rekor: Option<Arc<dyn arkhe_chain::RekorSubmitter>>,
    head: tokio::sync::Mutex<AnchorHead>,
}

impl InMemoryCustodyJournal {
    pub fn new(custody: Arc<AskCustodyConfig>) -> Self {
        Self {
            custody,
            rekor: None,
            head: tokio::sync::Mutex::new(AnchorHead::empty()),
        }
    }

    pub fn with_rekor_submitter(mut self, rekor: Arc<dyn arkhe_chain::RekorSubmitter>) -> Self {
        self.rekor = Some(rekor);
        self
    }

    async fn seal_and_append(
        &self,
        proof: &CitationProof,
    ) -> Result<(String, AskAnchorCustodyProof), String> {
        let event = VerifiedEvent::new(proof.clone());
        let event_id = event.event_id.clone();
        let mut head = self.head.lock().await;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "system clock before unix epoch".to_string())?
            .as_secs();
        let (_envelope, mut custody_proof) =
            self.custody.seal_event_async(&event, &head, now).await?;
        if let Some(ref rekor) = self.rekor {
            let digest = AskCustodyConfig::checkpoint_sha256(&custody_proof.checkpoint);
            let rekor_timeout = external_client_timeout("ARKHE_ASK_REKOR_TIMEOUT_MS");
            let witness = tokio::time::timeout(rekor_timeout, rekor.submit_digest(&digest))
                .await
                .map_err(|_| "Rekor checkpoint submission timed out".to_string())?
                .map_err(|e| format!("Rekor checkpoint submission failed: {e}"))?;
            custody_proof.rekor_witness = Some(witness);
        }
        *head = AnchorHead::from_checkpoint(event_id.clone(), &custody_proof.checkpoint)?;
        Ok((event_id, custody_proof))
    }
}

#[async_trait]
impl ProofJournal for InMemoryCustodyJournal {
    async fn record(&self, proof: &CitationProof) -> Result<String, String> {
        self.seal_and_append(proof).await.map(|(id, _)| id)
    }

    async fn record_with_custody(
        &self,
        proof: &CitationProof,
    ) -> Result<Option<AskAnchorCustodyProof>, String> {
        self.seal_and_append(proof).await.map(|(_, p)| Some(p))
    }

    async fn record_with_receipt_and_custody(
        &self,
        proof: &CitationProof,
    ) -> Result<(String, Option<AskAnchorCustodyProof>), String> {
        self.seal_and_append(proof)
            .await
            .map(|(id, p)| (id, Some(p)))
    }
}

/// Falha de publicação de um evento ou partição durante [`EventPublisher::publish_batch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchPublishFailure {
    pub event_id: String,
    pub partition_id: Option<i32>,
    pub error: String,
}

/// Resultado determinístico de uma publicação em lote no barramento de eventos.
///
/// Separa eventos confirmados pelo broker dos eventos cuja partição falhou para permitir
/// confirmação (`mark_published_batch`) e liberação de lease (`release_claim_batch`) parciais.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BatchPublishResult {
    pub published_event_ids: Vec<String>,
    pub failed_events: Vec<BatchPublishFailure>,
}

impl BatchPublishResult {
    /// Retorna os IDs dos eventos que falharam na publicação em lote.
    pub fn failed_event_ids(&self) -> Vec<String> {
        self.failed_events
            .iter()
            .map(|f| f.event_id.clone())
            .collect()
    }

    /// Retorna a primeira mensagem de erro registrada no lote, se houver.
    pub fn first_error(&self) -> Option<&str> {
        self.failed_events.first().map(|f| f.error.as_str())
    }
}

/// Resultado consolidado de um ciclo em lote do outbox relay (`relay_batch_with_lease`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OutboxBatchOutcome {
    pub claimed_count: usize,
    pub published_event_ids: Vec<String>,
    pub released_event_ids: Vec<String>,
    pub acked_count: u64,
    pub publish_errors: Vec<BatchPublishFailure>,
}

#[async_trait]
pub trait EventPublisher: Send + Sync {
    async fn publish(&self, event: &VerifiedEvent) -> Result<(), String>;

    /// Publica um lote de eventos. A implementação padrão delega sequencialmente para
    /// [`Self::publish`] para preservar retrocompatibilidade de todos os implementadores.
    async fn publish_batch(&self, events: &[VerifiedEvent]) -> Result<BatchPublishResult, String> {
        let mut result = BatchPublishResult {
            published_event_ids: Vec::with_capacity(events.len()),
            failed_events: Vec::new(),
        };
        for event in events {
            match self.publish(event).await {
                Ok(()) => result.published_event_ids.push(event.event_id.clone()),
                Err(error) => result.failed_events.push(BatchPublishFailure {
                    event_id: event.event_id.clone(),
                    partition_id: None,
                    error,
                }),
            }
        }
        Ok(result)
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;
    use arkhe_core::Digest32;
    use arkhe_runtime::portable_wer::{TimestampProvider, WerSigner};
    use arkhe_wormgraph::{
        akg_mmr::verify_inclusion_proof_checked,
        anchor::{CheckpointTrust, SignedCheckpoint, TimestampAuthorityTrust},
        regenerate::{CheckpointBinding, PROFILE_DIGEST_HEX},
    };
    use rskafka::record::{Record, RecordAndOffset};
    use std::collections::HashMap;

    fn sample_event() -> VerifiedEvent {
        VerifiedEvent::new(CitationProof {
            tenant_id: "tenant-a".into(),
            evidence_ids: vec!["e1".into()],
            record_digest: Digest32::blake3(b"unit-test", b"proof"),
        })
    }

    fn make_record(offset: i64, key: Option<Vec<u8>>, value: Option<Vec<u8>>) -> RecordAndOffset {
        RecordAndOffset {
            record: Record {
                key,
                value,
                headers: BTreeMap::new(),
                timestamp: rskafka::chrono::Utc::now(),
            },
            offset,
        }
    }

    #[test]
    fn parse_kafka_record_classifies_permanent_poison_pills() {
        // Tombstone
        let tombstone = make_record(0, Some(b"k".to_vec()), None);
        assert!(matches!(
            parse_kafka_record(&tombstone),
            Err(ConsumeRecordError::Permanent {
                reason: PoisonPillReason::Tombstone,
                ..
            })
        ));

        // Invalid JSON
        let bad_json = make_record(1, Some(b"k".to_vec()), Some(b"{not-json".to_vec()));
        assert!(matches!(
            parse_kafka_record(&bad_json),
            Err(ConsumeRecordError::Permanent {
                reason: PoisonPillReason::InvalidJson,
                ..
            })
        ));

        // Key mismatch
        let ev = sample_event();
        let bytes = serde_json::to_vec(&ev).unwrap();
        let key_mismatch = make_record(2, Some(b"wrong-key".to_vec()), Some(bytes.clone()));
        assert!(matches!(
            parse_kafka_record(&key_mismatch),
            Err(ConsumeRecordError::Permanent {
                reason: PoisonPillReason::KeyMismatch,
                ..
            })
        ));

        // Invalid event (version != 1)
        let mut bad_ev = sample_event();
        bad_ev.version = 99;
        let bad_ev_bytes = serde_json::to_vec(&bad_ev).unwrap();
        let invalid_ev = make_record(
            3,
            Some(bad_ev.event_id.as_bytes().to_vec()),
            Some(bad_ev_bytes),
        );
        assert!(matches!(
            parse_kafka_record(&invalid_ev),
            Err(ConsumeRecordError::Permanent {
                reason: PoisonPillReason::InvalidEvent,
                ..
            })
        ));

        // Valid event
        let valid = make_record(4, Some(ev.event_id.as_bytes().to_vec()), Some(bytes));
        assert_eq!(parse_kafka_record(&valid).unwrap(), ev);
    }

    #[test]
    fn db_pool_config_has_bounded_defaults() {
        let http = DbPoolConfig::http_default();
        let worker = DbPoolConfig::worker_default();
        assert!(http.max_connections >= 2);
        assert!(worker.max_connections >= 2);
        assert!(http.acquire_timeout > Duration::ZERO);
        assert!(worker.acquire_timeout > Duration::ZERO);
        assert_eq!(
            http.statement_cache_capacity, 0,
            "HTTP pool deve desabilitar statement cache por padrão para PgBouncer transaction mode"
        );
        assert_eq!(
            worker.statement_cache_capacity, 0,
            "Worker pool deve desabilitar statement cache por padrão para PgBouncer transaction mode"
        );
        assert_eq!(PgPoolConfig::default().statement_cache_capacity, 0);
    }

    #[test]
    fn db_pool_config_connect_options_applies_statement_cache_capacity() {
        let cfg = DbPoolConfig::http_default();
        let opts = cfg
            .connect_options("postgres://arkhe:secret@arkhe-postgres-pooler-rw:5432/arkhe")
            .expect("URL PostgreSQL válida deve gerar PgConnectOptions");
        assert!(
            format!("{opts:?}").contains("statement_cache_capacity: 0"),
            "PgConnectOptions deve conter statement_cache_capacity: 0, obtido: {opts:?}"
        );

        let custom = cfg.with_statement_cache_capacity(32);
        let custom_opts = custom
            .connect_options("postgres://arkhe:secret@127.0.0.1:5432/arkhe")
            .expect("URL PostgreSQL válida com cache explícito deve gerar PgConnectOptions");
        assert!(
            format!("{custom_opts:?}").contains("statement_cache_capacity: 32"),
            "PgConnectOptions deve refletir statement_cache_capacity: 32, obtido: {custom_opts:?}"
        );

        let pg_cfg = PgPoolConfig::default();
        let pg_opts = pg_cfg
            .connect_options("postgres://arkhe:secret@arkhe-postgres-pooler-rw:5432/arkhe")
            .expect("PgPoolConfig deve gerar PgConnectOptions com statement_cache_capacity(0)");
        assert!(
            format!("{pg_opts:?}").contains("statement_cache_capacity: 0"),
            "PgPoolConfig deve configurar statement_cache_capacity: 0, obtido: {pg_opts:?}"
        );
    }

    struct StubCursorStore {
        cursors: HashMap<i32, i64>,
        calls: std::sync::atomic::AtomicUsize,
    }

    #[async_trait]
    impl KafkaCursorStore for StubCursorStore {
        async fn fetch_topic_cursors(&self, _topic: &str) -> Result<HashMap<i32, i64>, String> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(self.cursors.clone())
        }
    }

    struct CappedClient {
        latest: i64,
        delay: Duration,
        in_flight: Arc<std::sync::atomic::AtomicUsize>,
        peak_in_flight: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait]
    impl KafkaPartitionOffsetClient for CappedClient {
        async fn latest_offset(&self) -> Result<i64, String> {
            let active = self
                .in_flight
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                + 1;
            self.peak_in_flight
                .fetch_max(active, std::sync::atomic::Ordering::SeqCst);
            tokio::time::sleep(self.delay).await;
            self.in_flight
                .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            Ok(self.latest)
        }
    }

    enum ScriptedPartitionOutcome {
        FailAfter(Duration, &'static str),
        HangUntilCancelled {
            started: Arc<tokio::sync::Notify>,
            cancelled: Arc<std::sync::atomic::AtomicBool>,
        },
    }

    struct DropFlag(Arc<std::sync::atomic::AtomicBool>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[async_trait]
    impl KafkaPartitionOffsetClient for ScriptedPartitionOutcome {
        async fn latest_offset(&self) -> Result<i64, String> {
            match self {
                Self::FailAfter(delay, msg) => {
                    tokio::time::sleep(*delay).await;
                    Err((*msg).to_string())
                }
                Self::HangUntilCancelled { started, cancelled } => {
                    let _guard = DropFlag(Arc::clone(cancelled));
                    started.notify_one();
                    std::future::pending::<()>().await;
                    unreachable!()
                }
            }
        }
    }

    #[tokio::test]
    async fn compute_kafka_offset_lag_enforces_semaphore_concurrency_cap() {
        let store = StubCursorStore {
            cursors: HashMap::from([(0, 1), (1, 2), (2, 3), (3, 4)]),
            calls: std::sync::atomic::AtomicUsize::new(0),
        };
        let in_flight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let peak_in_flight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut partitions = BTreeMap::new();
        for pid in 0..8 {
            partitions.insert(
                pid,
                Arc::new(CappedClient {
                    latest: 10,
                    delay: Duration::from_millis(15),
                    in_flight: Arc::clone(&in_flight),
                    peak_in_flight: Arc::clone(&peak_in_flight),
                }),
            );
        }

        let total = compute_kafka_offset_lag(
            &store,
            "arkhe.proofs.v1",
            &partitions,
            Duration::from_secs(2),
            3,
        )
        .await
        .unwrap();

        // Partitions 0..4 have cursors 1..=4 -> lags 9+8+7+6 = 30.
        // Partitions 4..8 default to cursor 0 -> lags 10*4 = 40.
        assert_eq!(total, 70);
        assert_eq!(store.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        let peak = peak_in_flight.load(std::sync::atomic::Ordering::SeqCst);
        assert!(
            (2..=3).contains(&peak),
            "expected bounded concurrency in 2..=3, got {peak}"
        );
    }

    #[tokio::test]
    async fn compute_kafka_offset_lag_cancels_inflight_tasks_on_error_and_timeout() {
        let store = StubCursorStore {
            cursors: HashMap::new(),
            calls: std::sync::atomic::AtomicUsize::new(0),
        };

        // 1. Broker error parity + sibling cancellation via JoinSet drop.
        let started = Arc::new(tokio::sync::Notify::new());
        let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut partitions = BTreeMap::new();
        partitions.insert(
            0,
            Arc::new(ScriptedPartitionOutcome::FailAfter(
                Duration::from_millis(15),
                "simulated broker failure",
            )),
        );
        partitions.insert(
            1,
            Arc::new(ScriptedPartitionOutcome::HangUntilCancelled {
                started: Arc::clone(&started),
                cancelled: Arc::clone(&cancelled),
            }),
        );

        let err = compute_kafka_offset_lag(
            &store,
            "arkhe.proofs.v1",
            &partitions,
            Duration::from_secs(5),
            DEFAULT_KAFKA_OFFSET_LAG_CONCURRENCY,
        )
        .await
        .unwrap_err();
        assert_eq!(err, "simulated broker failure");
        tokio::task::yield_now().await;
        assert!(
            cancelled.load(std::sync::atomic::Ordering::SeqCst),
            "remaining in-flight partition task must be cancelled on JoinSet drop"
        );

        // 2. Per-partition timeout parity + sibling cancellation.
        let started_t = Arc::new(tokio::sync::Notify::new());
        let cancelled_t = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut timeout_partitions = BTreeMap::new();
        timeout_partitions.insert(
            0,
            Arc::new(ScriptedPartitionOutcome::HangUntilCancelled {
                started: Arc::clone(&started_t),
                cancelled: Arc::clone(&cancelled_t),
            }),
        );
        timeout_partitions.insert(
            1,
            Arc::new(ScriptedPartitionOutcome::FailAfter(
                Duration::from_secs(5),
                "too late",
            )),
        );

        let timeout_err = compute_kafka_offset_lag(
            &store,
            "arkhe.proofs.v1",
            &timeout_partitions,
            Duration::from_millis(25),
            DEFAULT_KAFKA_OFFSET_LAG_CONCURRENCY,
        )
        .await
        .unwrap_err();
        assert_eq!(timeout_err, "Kafka latest offset timed out");
        tokio::task::yield_now().await;
        assert!(
            cancelled_t.load(std::sync::atomic::Ordering::SeqCst),
            "timed-out partition task must be cancelled on JoinSet drop"
        );
    }

    #[tokio::test]
    async fn compute_kafka_offset_lag_empty_partitions_skips_cursor_query() {
        let store = StubCursorStore {
            cursors: HashMap::new(),
            calls: std::sync::atomic::AtomicUsize::new(0),
        };
        let partitions: BTreeMap<i32, Arc<CappedClient>> = BTreeMap::new();
        let total = compute_kafka_offset_lag(
            &store,
            "arkhe.proofs.v1",
            &partitions,
            DEFAULT_KAFKA_OFFSET_LAG_TIMEOUT,
            DEFAULT_KAFKA_OFFSET_LAG_CONCURRENCY,
        )
        .await
        .unwrap();
        assert_eq!(total, 0);
        assert_eq!(store.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[test]
    fn outbox_worker_config_supports_lag_sample_interval_default_and_env() {
        let default_cfg = OutboxWorkerConfig::default();
        assert_eq!(default_cfg.lag_sample_interval, Duration::from_secs(5));

        let overridden = OutboxWorkerConfig::from_env_lookup(|name| match name {
            "ARKHE_OUTBOX_LAG_SAMPLE_INTERVAL_MS" => Some("1500".into()),
            "ARKHE_OUTBOX_DRAIN_TIMEOUT_MS" => Some("4000".into()),
            _ => None,
        });
        assert_eq!(overridden.lag_sample_interval, Duration::from_millis(1500));
        assert_eq!(overridden.drain_timeout, Duration::from_millis(4000));

        // Zero or invalid values fall back safely to the 5-second default.
        let invalid = OutboxWorkerConfig::from_env_lookup(|name| match name {
            "ARKHE_OUTBOX_LAG_SAMPLE_INTERVAL_MS" => Some("0".into()),
            _ => None,
        });
        assert_eq!(invalid.lag_sample_interval, Duration::from_secs(5));
    }

    #[tokio::test]
    async fn sample_partition_lags_fans_out_concurrently_with_bounded_concurrency() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Instant;

        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));
        let mut cursors = HashMap::new();
        for p in 0..8 {
            cursors.insert(p, (p as i64) * 10);
        }
        // Partition 7 has cursor ahead of latest to verify non-negative clamping.
        cursors.insert(7, 500);

        let started = Instant::now();
        let in_flight_clone = Arc::clone(&in_flight);
        let max_seen_clone = Arc::clone(&max_seen);
        let per_partition = sample_partition_lags(0..8, &cursors, 4, move |pid| {
            let in_flight = Arc::clone(&in_flight_clone);
            let max_seen = Arc::clone(&max_seen_clone);
            async move {
                let current = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                max_seen.fetch_max(current, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(80)).await;
                in_flight.fetch_sub(1, Ordering::SeqCst);
                Ok((pid as i64) * 10 + (pid as i64) + 1)
            }
        })
        .await
        .expect("concurrent lag sampling should succeed");

        let elapsed = started.elapsed();
        assert_eq!(per_partition.len(), 8);
        assert!(
            max_seen.load(Ordering::SeqCst) <= 4,
            "concurrency exceeded semaphore bound: {}",
            max_seen.load(Ordering::SeqCst)
        );
        assert!(
            max_seen.load(Ordering::SeqCst) >= 2,
            "expected concurrent fan-out across partitions"
        );
        // 8 partitions at 80ms each sequentially would take >= 640ms; with concurrency=4 it takes ~160ms.
        assert!(
            elapsed < Duration::from_millis(450),
            "expected bounded concurrent speedup over sequential execution, elapsed={elapsed:?}"
        );
        assert_eq!(
            per_partition,
            vec![
                (0, 1),
                (1, 2),
                (2, 3),
                (3, 4),
                (4, 5),
                (5, 6),
                (6, 7),
                (7, 0),
            ]
        );
    }

    #[test]
    fn epoch_custody_proof_serde_roundtrip_and_legacy_compatibility() {
        let mut mmr = arkhe_wormgraph::akg_mmr::Mmr::new();
        let leaf0 = Digest32::blake3(b"AKG:TEST:EPOCH:v1\0", b"leaf-0");
        let leaf1 = Digest32::blake3(b"AKG:TEST:EPOCH:v1\0", b"leaf-1");
        mmr.append(leaf0.0);
        mmr.append(leaf1.0);
        let inclusion = mmr.generate_proof(0).expect("inclusion proof");

        let epoch = EpochCustodyProof {
            batch_checkpoint_id: "epoch-batch-001".into(),
            leaf_index: 0,
            leaf_count: 2,
            mmr_inclusion_proof: inclusion,
        };
        let encoded = serde_json::to_value(&epoch).expect("serialize epoch proof");
        let decoded: EpochCustodyProof =
            serde_json::from_value(encoded).expect("deserialize epoch proof");
        assert_eq!(decoded, epoch);

        let profile_digest = Digest32(hex::decode(PROFILE_DIGEST_HEX).unwrap().try_into().unwrap());
        let binding = CheckpointBinding {
            tenant_id: "arkhe-ask".into(),
            stream_id: "citation-proofs".into(),
            leaf_count: 2,
            mmr_size: mmr.node_count() as u64,
            root: Digest32(mmr.root()),
            peaks: mmr.peaks().into_iter().map(Digest32).collect(),
            profile_digest,
            covered_up_to: leaf1,
        };
        let cp =
            SignedCheckpoint::from_binding(&binding, [0x11; 32], 1_750_000_000, "00".repeat(64));

        // Legacy JSON without `epoch_proof` must deserialize cleanly.
        let legacy_json = serde_json::json!({
            "policy_digest_hex": leaf0.to_hex(),
            "envelope_hash_hex": leaf1.to_hex(),
            "checkpoint": cp,
        });
        let legacy: AskAnchorCustodyProof =
            serde_json::from_value(legacy_json).expect("legacy custody proof deserializes");
        assert!(legacy.epoch_proof.is_none());

        // Epoch JSON with `epoch_proof` round-trips cleanly.
        let with_epoch = AskAnchorCustodyProof {
            epoch_proof: Some(epoch.clone()),
            ..legacy
        };
        let roundtrip: AskAnchorCustodyProof =
            serde_json::from_value(serde_json::to_value(&with_epoch).unwrap()).unwrap();
        assert_eq!(roundtrip.epoch_proof, Some(epoch));
    }

    #[test]
    fn advance_batch_with_proofs_matches_full_mmr_across_multiple_epochs() {
        let mut full_mmr = arkhe_wormgraph::akg_mmr::Mmr::new();
        let mut head = MmrHead::default();
        let batch_sizes = [1usize, 3, 5, 8, 7, 13];
        let mut next_leaf_id = 0u64;

        for &batch_size in &batch_sizes {
            let mut leaves = Vec::with_capacity(batch_size);
            for _ in 0..batch_size {
                let leaf =
                    Digest32::blake3(b"AKG:TEST:EPOCH-BATCH:v1\0", &next_leaf_id.to_le_bytes());
                full_mmr.append(leaf.0);
                leaves.push(leaf);
                next_leaf_id += 1;
            }

            let (snap, proofs) =
                advance_batch_with_proofs(&head, &leaves).expect("advance_batch_with_proofs");
            assert_eq!(snap.leaf_count, next_leaf_id);
            assert_eq!(snap.mmr_size, full_mmr.node_count() as u64);
            assert_eq!(snap.root, Digest32(full_mmr.root()));
            let expected_peaks: Vec<Digest32> =
                full_mmr.peaks().into_iter().map(Digest32).collect();
            assert_eq!(snap.peaks, expected_peaks);
            assert_eq!(proofs.len(), batch_size);

            for (idx, (leaf, proof)) in leaves.iter().zip(proofs.iter()).enumerate() {
                assert_eq!(proof.leaf_index, head.leaf_count + idx as u64);
                assert_eq!(proof.total_leaves, snap.leaf_count);
                verify_inclusion_proof_checked(&leaf.0, proof, &snap.root.0)
                    .expect("incremental inclusion proof must verify against epoch root");

                let mut tampered = leaf.0;
                tampered[0] ^= 0xff;
                assert!(
                    verify_inclusion_proof_checked(&tampered, proof, &snap.root.0).is_err(),
                    "tampered leaf must fail inclusion verification"
                );
            }

            head = MmrHead {
                leaf_count: snap.leaf_count,
                peaks: snap.peaks,
            };
        }
    }

    #[test]
    fn seal_batch_from_head_seals_once_and_verifies_every_event_offline() {
        use arkhe_verify_core::rfc3161::{
            build_p256_tsa_chain_from_seeds, build_rfc3161_cms_token_from_seed,
        };
        use arkhe_wormgraph::anchor::TimestampProof;
        use ed25519_dalek::{Signer, SigningKey};
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingSigner {
            key: SigningKey,
            calls: Arc<AtomicUsize>,
        }
        #[async_trait]
        impl WerSigner for CountingSigner {
            async fn sign(&self, payload: &[u8]) -> Result<[u8; 64], String> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(self.key.sign(payload).to_bytes())
            }
            fn public_key(&self) -> [u8; 32] {
                self.key.verifying_key().to_bytes()
            }
            fn key_id(&self) -> Option<&str> {
                Some("kms/unit-epoch-batch@v1")
            }
        }

        struct CountingTsa {
            tsa_der: Vec<u8>,
            tsa_seed: [u8; 32],
            calls: Arc<AtomicUsize>,
        }
        #[async_trait]
        impl TimestampProvider for CountingTsa {
            async fn timestamp_checkpoint(
                &self,
                checkpoint: &SignedCheckpoint,
            ) -> Result<TimestampProof, String> {
                let serial = self.calls.fetch_add(1, Ordering::SeqCst) as u64 + 1;
                let imprint = checkpoint.timestamp_imprint();
                let token_der = build_rfc3161_cms_token_from_seed(
                    &imprint,
                    serial,
                    checkpoint.issued_at,
                    &self.tsa_seed,
                    std::slice::from_ref(&self.tsa_der),
                )?;
                Ok(TimestampProof::Rfc3161CmsToken {
                    tsa_id: "unit-tsa@1".into(),
                    token_der_hex: hex::encode(token_der),
                    gen_time: checkpoint.issued_at,
                    message_imprint_hex: hex::encode(imprint),
                })
            }
        }

        let now = 1_750_000_000u64;
        let root_seed = [0x11u8; 32];
        let tsa_seed = [0x22u8; 32];
        let (root_der, tsa_der) =
            build_p256_tsa_chain_from_seeds(&root_seed, &tsa_seed, now - 3_600, now + 86_400 * 365)
                .unwrap();

        let kms_calls = Arc::new(AtomicUsize::new(0));
        let tsa_calls = Arc::new(AtomicUsize::new(0));
        let signing_key = SigningKey::from_bytes(&[0x55u8; 32]);
        let pk = signing_key.verifying_key().to_bytes();
        let policy_digest = Digest32::blake3(b"AKG:TEST:POLICY:v1\0", b"epoch-unit");

        let cfg = AskCustodyConfig {
            policy_digest,
            signer: Arc::new(CountingSigner {
                key: signing_key,
                calls: Arc::clone(&kms_calls),
            }),
            tsa_provider: Arc::new(CountingTsa {
                tsa_der,
                tsa_seed,
                calls: Arc::clone(&tsa_calls),
            }),
            trust: CheckpointTrust {
                log_id: [0x33u8; 32],
                public_key: pk,
                tenant_id: "arkhe-ask".into(),
                stream_id: "citation-proofs".into(),
                minimum_leaf_count: 1,
                maximum_leaf_count: 100_000,
                earliest_issued_at: 1,
                latest_issued_at: u64::MAX / 2,
                rotated_keys: vec![],
                witness_quorum: None,
                timestamp_trust: None,
                timestamp_authority: Some(TimestampAuthorityTrust {
                    trusted_authorities: BTreeMap::new(),
                    pinned_tsa_root_certs_der_hex: vec![hex::encode(&root_der)],
                    max_skew_secs: 60,
                    required: true,
                    require_rfc3161_cms: true,
                }),
            },
            require_production_custody: true,
        };

        let batch1: Vec<VerifiedEvent> = (0..5)
            .map(|i| {
                VerifiedEvent::new(CitationProof {
                    tenant_id: "tenant-a".into(),
                    evidence_ids: vec![format!("e-{i}")],
                    record_digest: Digest32::blake3(b"unit-batch-1", &[i as u8]),
                })
            })
            .collect();

        let sealed1 = cfg
            .seal_batch_from_head_with_timeout(
                &batch1,
                &MmrHead::default(),
                now,
                Duration::from_secs(5),
            )
            .expect("seal batch 1");
        assert_eq!(sealed1.len(), 5);
        assert_eq!(kms_calls.load(Ordering::SeqCst), 1);
        assert_eq!(tsa_calls.load(Ordering::SeqCst), 1);

        let batch1_id = sealed1[0]
            .1
            .epoch_proof
            .as_ref()
            .unwrap()
            .batch_checkpoint_id
            .clone();
        for (idx, (env, proof)) in sealed1.iter().enumerate() {
            let epoch = proof.epoch_proof.as_ref().unwrap();
            assert_eq!(epoch.batch_checkpoint_id, batch1_id);
            assert_eq!(epoch.leaf_index, idx as u64);
            assert_eq!(epoch.leaf_count, 5);
            cfg.verify_replayed_anchor(env, Some(&policy_digest.to_hex()), Some(proof))
                .expect("batch 1 event must verify offline");
        }

        // Advance into a second epoch batch from batch 1's head.
        let head1 = MmrHead {
            leaf_count: sealed1[4].1.checkpoint.leaf_count,
            peaks: sealed1[4]
                .1
                .checkpoint
                .peaks
                .iter()
                .copied()
                .map(Digest32)
                .collect(),
        };
        let batch2: Vec<VerifiedEvent> = (5..9)
            .map(|i| {
                VerifiedEvent::new(CitationProof {
                    tenant_id: "tenant-b".into(),
                    evidence_ids: vec![format!("e-{i}")],
                    record_digest: Digest32::blake3(b"unit-batch-2", &[i as u8]),
                })
            })
            .collect();

        let sealed2 = cfg
            .seal_batch_from_head_with_timeout(&batch2, &head1, now + 1, Duration::from_secs(5))
            .expect("seal batch 2");
        assert_eq!(sealed2.len(), 4);
        assert_eq!(kms_calls.load(Ordering::SeqCst), 2);
        assert_eq!(tsa_calls.load(Ordering::SeqCst), 2);

        for (idx, (env, proof)) in sealed2.iter().enumerate() {
            let epoch = proof.epoch_proof.as_ref().unwrap();
            assert_eq!(epoch.leaf_index, 5 + idx as u64);
            assert_eq!(epoch.leaf_count, 9);
            cfg.verify_replayed_anchor(env, Some(&policy_digest.to_hex()), Some(proof))
                .expect("batch 2 event must verify offline");
        }

        // Tampering with an inclusion proof hash must fail replay verification.
        let (env0, mut tampered_proof) = sealed2[0].clone();
        tampered_proof
            .epoch_proof
            .as_mut()
            .unwrap()
            .mmr_inclusion_proof
            .hashes[0][0] ^= 0x01;
        assert!(
            cfg.verify_replayed_anchor(&env0, Some(&policy_digest.to_hex()), Some(&tampered_proof))
                .is_err(),
            "tampered MMR inclusion proof must be rejected on replay"
        );
    }

    #[test]
    fn outbox_worker_config_parses_max_batch_size() {
        assert_eq!(
            OutboxWorkerConfig::default().max_batch_size,
            DEFAULT_OUTBOX_MAX_BATCH_SIZE
        );
        let cfg = OutboxWorkerConfig::from_env_lookup(|name| match name {
            "ARKHE_OUTBOX_MAX_BATCH_SIZE" => Some("128".into()),
            _ => None,
        });
        assert_eq!(cfg.max_batch_size, 128);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_kafka_quarantine_redacts_sensitive_headers_and_preserves_safe_headers() {
        let mut headers = BTreeMap::new();
        headers.insert(
            "Authorization".to_string(),
            b"Bearer super-secret-jwt".to_vec(),
        );
        headers.insert("cookie".to_string(), b"session=secret-cookie".to_vec());
        headers.insert("X-Api-Key".to_string(), b"ak_live_secret_123".to_vec());
        headers.insert(
            "Proxy-Authorization".to_string(),
            b"Basic dXNlcjpwYXNz".to_vec(),
        );
        headers.insert("Set-Cookie".to_string(), b"sid=abc; HttpOnly".to_vec());
        headers.insert("traceparent".to_string(), b"00-abc-def-01".to_vec());
        headers.insert("x-binary".to_string(), vec![0xff, 0x00, 0xab]);

        let serialized = serialize_kafka_headers(&headers);
        let obj = serialized
            .as_object()
            .expect("serialized headers must be a JSON object");

        for sensitive_key in [
            "Authorization",
            "cookie",
            "X-Api-Key",
            "Proxy-Authorization",
            "Set-Cookie",
        ] {
            assert_eq!(
                obj.get(sensitive_key).and_then(|v| v.as_str()),
                Some(REDACTED_KAFKA_HEADER_VALUE),
                "sensitive header `{sensitive_key}` must be redacted before quarantine persistence"
            );
        }

        let raw_json = serialized.to_string();
        assert!(!raw_json.contains("super-secret-jwt"));
        assert!(!raw_json.contains("secret-cookie"));
        assert!(!raw_json.contains("ak_live_secret_123"));
        assert!(!raw_json.contains("dXNlcjpwYXNz"));
        assert!(!raw_json.contains("sid=abc"));

        assert_eq!(
            obj.get("traceparent").and_then(|v| v.as_str()),
            Some("00-abc-def-01")
        );
        assert_eq!(
            obj.get("x-binary").and_then(|v| v.as_str()),
            Some("hex:ff00ab")
        );
    }

    #[test]
    fn test_kafka_quarantine_retention_migration_defines_ttl_and_security_definer_purge() {
        let migration_sql =
            include_str!("../migrations/20261222000001_kafka_quarantine_retention.sql");
        assert!(
            migration_sql
                .contains("expires_at TIMESTAMPTZ DEFAULT (NOW() + INTERVAL '30 days') NOT NULL"),
            "retention migration must add expires_at with 30-day default TTL"
        );
        assert!(
            migration_sql.contains("ask_quarantine_purge_expired("),
            "retention migration must define ask_quarantine_purge_expired(p_now TIMESTAMPTZ)"
        );
        assert!(
            migration_sql.contains("SECURITY DEFINER"),
            "ask_quarantine_purge_expired must be SECURITY DEFINER"
        );
        assert!(
            migration_sql.contains("GRANT EXECUTE ON FUNCTION %I.ask_quarantine_purge_expired(TIMESTAMPTZ) TO arkhe_ask_quarantine_worker"),
            "ask_quarantine_purge_expired must be executable exclusively by arkhe_ask_quarantine_worker"
        );
    }

    #[test]
    fn test_quarantine_purge_config_defaults_and_fails_closed_on_invalid_interval() {
        let default_cfg = QuarantinePurgeConfig::from_env_lookup(|_| None)
            .expect("variável ausente deve usar o padrão de 300s");
        assert_eq!(
            default_cfg.interval(),
            Duration::from_secs(DEFAULT_QUARANTINE_PURGE_INTERVAL_SECS)
        );

        let valid_cfg = QuarantinePurgeConfig::from_env_lookup(|_| Some(" 45 ".into()))
            .expect("inteiro positivo válido deve ser aceito");
        assert_eq!(valid_cfg.interval(), Duration::from_secs(45));

        for invalid in ["0", "-1", "-300", "", "   ", "abc", "1.5"] {
            let err = QuarantinePurgeConfig::from_env_lookup(|_| Some(invalid.into())).expect_err(
                &format!("valor inválido '{invalid}' deve falhar fechado (fail-closed)"),
            );
            assert!(
                err.contains("FAIL_CLOSED:"),
                "erro deve conter marcador FAIL_CLOSED:, obtido: {err}"
            );
        }

        let zero_err = QuarantinePurgeConfig::new(Duration::ZERO)
            .expect_err("Duration::ZERO deve falhar fechado");
        assert!(zero_err.contains("FAIL_CLOSED:"));
    }
}
