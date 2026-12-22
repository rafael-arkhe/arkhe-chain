use std::{str::FromStr, time::Duration};

use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions},
    PgPool,
};

/// Capacidade padrão do cache de prepared statements do SQLx (`0` para compatibilidade
/// com PgBouncer em `poolMode: transaction`).
pub const DEFAULT_PG_STATEMENT_CACHE_CAPACITY: usize = 0;

/// Variável de ambiente que força o modo compatível com PgBouncer transaction pooling
/// (`statement_cache_capacity = 0`).
pub const ENV_PG_TRANSACTION_POOLING: &str = "ARKHE_PG_TRANSACTION_POOLING";

/// Variável de ambiente opcional para sobrescrever `statement_cache_capacity` quando
/// `ARKHE_PG_TRANSACTION_POOLING` não estiver habilitada.
pub const ENV_PG_STATEMENT_CACHE_CAPACITY: &str = "ARKHE_PG_STATEMENT_CACHE_CAPACITY";

/// Retorna `true` quando `ARKHE_PG_TRANSACTION_POOLING` está definida como `"true"` ou `"1"`.
pub fn pg_transaction_pooling_enabled() -> bool {
    pg_transaction_pooling_enabled_with(|k| std::env::var(k).ok())
}

pub(crate) fn pg_transaction_pooling_enabled_with<F>(lookup: F) -> bool
where
    F: Fn(&str) -> Option<String>,
{
    lookup(ENV_PG_TRANSACTION_POOLING)
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1"))
        .unwrap_or(false)
}

/// Resolve a capacidade efetiva do cache de prepared statements respeitando
/// `ARKHE_PG_TRANSACTION_POOLING` (fail-closed para `0`) e o padrão seguro `0`.
pub fn resolve_statement_cache_capacity() -> usize {
    resolve_statement_cache_capacity_with(|k| std::env::var(k).ok())
}

pub(crate) fn resolve_statement_cache_capacity_with<F>(lookup: F) -> usize
where
    F: Fn(&str) -> Option<String>,
{
    if pg_transaction_pooling_enabled_with(&lookup) {
        return 0;
    }
    lookup(ENV_PG_STATEMENT_CACHE_CAPACITY)
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(DEFAULT_PG_STATEMENT_CACHE_CAPACITY)
}

/// Contrato de configuração do pool PostgreSQL compatível com PgBouncer `poolMode: transaction`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PgPoolConfig {
    pub max_connections: u32,
    pub statement_cache_capacity: usize,
    pub acquire_timeout: Option<Duration>,
}

impl PgPoolConfig {
    /// Cria uma configuração com `statement_cache_capacity = 0` por padrão (seguro para PgBouncer).
    pub const fn new(max_connections: u32) -> Self {
        Self {
            max_connections,
            statement_cache_capacity: DEFAULT_PG_STATEMENT_CACHE_CAPACITY,
            acquire_timeout: None,
        }
    }

    /// Cria uma configuração a partir do ambiente (`ARKHE_PG_TRANSACTION_POOLING` /
    /// `ARKHE_PG_STATEMENT_CACHE_CAPACITY`), mantendo `0` como padrão seguro.
    pub fn from_env(max_connections: u32) -> Self {
        Self::from_env_with(max_connections, |k| std::env::var(k).ok())
    }

    /// Cria uma configuração a partir do ambiente com `max_connections` e `acquire_timeout`
    /// explícitos, mantendo `statement_cache_capacity = 0` como padrão seguro para PgBouncer.
    pub fn from_env_or_defaults(max_connections: u32, acquire_timeout: Duration) -> Self {
        Self::from_env(max_connections).with_acquire_timeout(acquire_timeout)
    }

    pub(crate) fn from_env_with<F>(max_connections: u32, lookup: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        Self {
            max_connections,
            statement_cache_capacity: resolve_statement_cache_capacity_with(lookup),
            acquire_timeout: None,
        }
    }

    /// Sobrescreve explicitamente `statement_cache_capacity`.
    pub const fn with_statement_cache_capacity(mut self, statement_cache_capacity: usize) -> Self {
        self.statement_cache_capacity = statement_cache_capacity;
        self
    }

    /// Define `acquire_timeout` para o pool PostgreSQL.
    pub const fn with_acquire_timeout(mut self, acquire_timeout: Duration) -> Self {
        self.acquire_timeout = Some(acquire_timeout);
        self
    }

    /// Constrói [`PgConnectOptions`] aplicando `statement_cache_capacity` configurada.
    pub fn connect_options(&self, database_url: &str) -> Result<PgConnectOptions, sqlx::Error> {
        Ok(PgConnectOptions::from_str(database_url)?
            .statement_cache_capacity(self.statement_cache_capacity))
    }

    /// Abre um [`PgPool`] com `max_connections`, `acquire_timeout` e `statement_cache_capacity` configurados.
    pub async fn connect(&self, database_url: &str) -> Result<PgPool, sqlx::Error> {
        let opts = self.connect_options(database_url)?;
        let mut pool_opts = PgPoolOptions::new().max_connections(self.max_connections);
        if let Some(timeout) = self.acquire_timeout {
            pool_opts = pool_opts.acquire_timeout(timeout);
        }
        pool_opts.connect_with(opts).await
    }

    /// Cria um [`PgPool`] lazy com `max_connections`, `acquire_timeout` e `statement_cache_capacity` configurados.
    pub fn connect_lazy(&self, database_url: &str) -> Result<PgPool, sqlx::Error> {
        let opts = self.connect_options(database_url)?;
        let mut pool_opts = PgPoolOptions::new().max_connections(self.max_connections);
        if let Some(timeout) = self.acquire_timeout {
            pool_opts = pool_opts.acquire_timeout(timeout);
        }
        Ok(pool_opts.connect_lazy_with(opts))
    }
}

/// Constrói [`PgConnectOptions`] para `database_url` respeitando `ARKHE_PG_TRANSACTION_POOLING`
/// e aplicando `statement_cache_capacity(0)` por padrão para compatibilidade com PgBouncer.
pub fn connect_options(database_url: &str) -> Result<PgConnectOptions, sqlx::Error> {
    PgPoolConfig::from_env(1).connect_options(database_url)
}

pub async fn connect(database_url: &str, max_connections: u32) -> Result<PgPool, sqlx::Error> {
    PgPoolConfig::from_env(max_connections)
        .connect(database_url)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_options_disables_statement_cache_for_pgbouncer() {
        let default_cfg = PgPoolConfig::from_env_with(16, |_| None);
        assert_eq!(default_cfg.statement_cache_capacity, 0);
        let opts = default_cfg
            .connect_options("postgres://arkhe:secret@127.0.0.1:6432/arkhe")
            .expect("PgConnectOptions válido");
        assert!(
            format!("{opts:?}").contains("statement_cache_capacity: 0"),
            "PgConnectOptions deve desabilitar statement_cache_capacity por padrão, obtido: {opts:?}"
        );

        // Quando ARKHE_PG_TRANSACTION_POOLING=true, força statement_cache_capacity=0 mesmo com override
        let forced_tx_pooling = PgPoolConfig::from_env_with(16, |key| match key {
            ENV_PG_TRANSACTION_POOLING => Some("true".to_string()),
            ENV_PG_STATEMENT_CACHE_CAPACITY => Some("64".to_string()),
            _ => None,
        });
        assert_eq!(forced_tx_pooling.statement_cache_capacity, 0);
        let forced_opts = forced_tx_pooling
            .connect_options("postgres://arkhe:secret@127.0.0.1:6432/arkhe")
            .expect("PgConnectOptions válido");
        assert!(
            format!("{forced_opts:?}").contains("statement_cache_capacity: 0"),
            "ARKHE_PG_TRANSACTION_POOLING=true deve forçar statement_cache_capacity: 0, obtido: {forced_opts:?}"
        );

        // Sem transaction pooling habilitado, permite override explícito quando solicitado
        let custom_cfg = PgPoolConfig::from_env_with(16, |key| match key {
            ENV_PG_TRANSACTION_POOLING => Some("false".to_string()),
            ENV_PG_STATEMENT_CACHE_CAPACITY => Some("32".to_string()),
            _ => None,
        });
        assert_eq!(custom_cfg.statement_cache_capacity, 32);
        let custom_opts = custom_cfg
            .connect_options("postgres://arkhe:secret@127.0.0.1:5432/arkhe")
            .expect("PgConnectOptions válido");
        assert!(
            format!("{custom_opts:?}").contains("statement_cache_capacity: 32"),
            "Override explícito deve aplicar statement_cache_capacity: 32, obtido: {custom_opts:?}"
        );
    }
}
