//! Configuração de pools PostgreSQL, timeouts externos e expurgo de quarentena Kafka para `arkhe-ask`.

use crate::events_pg::PgProofJournal;
use sqlx::PgPool;
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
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
/// `statement_cache_capacity` and enforcing the shared fail-closed `ARKHE_ENV` vs `DATABASE_URL` guard.
pub fn parse_pg_connect_options(
    database_url: &str,
    statement_cache_capacity: usize,
) -> Result<sqlx::postgres::PgConnectOptions, sqlx::Error> {
    arkhe_sql::pool::PgPoolConfig::from_env(1)
        .with_statement_cache_capacity(statement_cache_capacity)
        .connect_options(database_url)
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
        parse_pg_connect_options(database_url, self.statement_cache_capacity)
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
        parse_pg_connect_options(database_url, self.statement_cache_capacity)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_pg_connect_options_rejects_staging_url_in_production() {
        let err = parse_pg_connect_options(
            "postgres://arkhe:secret@pg-staging.arkhe.internal:5432/arkhe_staging",
            0,
        )
        .expect_err("parse_pg_connect_options deve rejeitar URL de staging em Production");
        let msg = err.to_string();
        assert!(
            msg.contains("FAIL_CLOSED") && msg.contains("staging"),
            "erro esperado de guarda fail-closed de ambiente, obtido: {msg}"
        );

        let opts = parse_pg_connect_options(
            "postgres://arkhe:secret@arkhe-postgres-pooler-rw:6432/arkhe",
            0,
        )
        .expect("URL produtiva válida deve ser aceita por parse_pg_connect_options");
        assert!(
            format!("{opts:?}").contains("statement_cache_capacity: 0"),
            "PgConnectOptions deve manter statement_cache_capacity: 0, obtido: {opts:?}"
        );
    }
}
