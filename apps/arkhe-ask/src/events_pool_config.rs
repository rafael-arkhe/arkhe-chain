//! Configuração de pools PostgreSQL, timeouts externos e expurgo de quarentena Kafka para `arkhe-ask`.

pub use crate::events::{
    default_statement_cache_capacity, external_client_timeout, parse_pg_connect_options,
    pg_transaction_pooling_enabled, run_quarantine_purge_loop, DbPoolConfig, PgPoolConfig,
    QuarantinePurgeConfig, DEFAULT_EXTERNAL_CLIENT_TIMEOUT, DEFAULT_HTTP_PG_MAX_CONNECTIONS,
    DEFAULT_KAFKA_OFFSET_LAG_CONCURRENCY, DEFAULT_KAFKA_OFFSET_LAG_TIMEOUT,
    DEFAULT_LAG_SAMPLE_CONCURRENCY, DEFAULT_OUTBOX_LAG_SAMPLE_INTERVAL,
    DEFAULT_OUTBOX_LEASE_DURATION, DEFAULT_OUTBOX_MAX_BATCH_SIZE, DEFAULT_PG_ACQUIRE_TIMEOUT,
    DEFAULT_PG_STATEMENT_CACHE_CAPACITY, DEFAULT_QUARANTINE_PURGE_INTERVAL_SECS,
    DEFAULT_WORKER_PG_MAX_CONNECTIONS, ENV_PG_TRANSACTION_POOLING,
    ENV_QUARANTINE_PURGE_INTERVAL_SECS,
};
