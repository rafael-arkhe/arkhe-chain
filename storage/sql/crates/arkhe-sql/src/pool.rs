use std::{fmt, str::FromStr, time::Duration};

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

/// Variável de ambiente que define o ambiente de execução para validação fail-closed de `DATABASE_URL`.
pub const ENV_ARKHE_ENV: &str = "ARKHE_ENV";

/// Variável de ambiente opcional para a URL PostgreSQL dedicada a leituras (`Pooler` `type: ro`).
pub const ENV_DATABASE_READ_URL: &str = "DATABASE_READ_URL";

/// Ambiente de execução resolvido a partir de `ARKHE_ENV` (padrão fail-closed: [`Self::Production`]).
///
/// Segue a convenção fail-closed de `arkhe-barrier`: valores ausentes, vazios ou desconhecidos
/// assumem [`Self::Production`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeDbEnv {
    /// Produção (padrão fail-closed quando `ARKHE_ENV` está ausente ou desconhecido).
    Production,
    /// Homologação / staging.
    Staging,
    /// Desenvolvimento, teste ou execução local.
    Development,
}

impl RuntimeDbEnv {
    /// Resolve o ambiente a partir de `ARKHE_ENV`, assumindo [`Self::Production`] fail-closed.
    #[must_use]
    pub fn from_env() -> Self {
        Self::from_env_value(std::env::var(ENV_ARKHE_ENV).ok().as_deref())
    }

    /// Interpreta um valor opcional de `ARKHE_ENV`; ausente, vazio ou desconhecido resolve
    /// fail-closed para [`Self::Production`].
    #[must_use]
    pub fn from_env_value(value: Option<&str>) -> Self {
        match value.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
            Some("development" | "dev" | "local" | "test" | "testing") => Self::Development,
            Some("staging" | "stage" | "stg" | "homolog" | "homologacao" | "preprod") => {
                Self::Staging
            }
            _ => Self::Production,
        }
    }

    pub(crate) fn from_lookup<F>(lookup: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        Self::from_env_value(lookup(ENV_ARKHE_ENV).as_deref())
    }

    /// Retorna o rótulo textual canônico do ambiente.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Production => "production",
            Self::Staging => "staging",
            Self::Development => "development",
        }
    }
}

impl fmt::Display for RuntimeDbEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Erro fail-closed emitido quando `DATABASE_URL` é inválida ou incompatível com `ARKHE_ENV`.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DatabaseUrlEnvError {
    /// Falha ao interpretar `DATABASE_URL` como opções válidas de conexão PostgreSQL.
    #[error("FAIL_CLOSED: DATABASE_URL inválida para validação de ambiente ({env}): {reason}")]
    InvalidUrl { env: RuntimeDbEnv, reason: String },
    /// `DATABASE_URL` contém marcador de ambiente incompatível com `ARKHE_ENV`.
    #[error(
        "FAIL_CLOSED: DATABASE_URL incompatível com ARKHE_ENV={env} ({component} contém marcador proibido '{marker}')"
    )]
    EnvironmentMismatch {
        env: RuntimeDbEnv,
        component: &'static str,
        marker: &'static str,
    },
}

impl From<DatabaseUrlEnvError> for sqlx::Error {
    fn from(err: DatabaseUrlEnvError) -> Self {
        sqlx::Error::Configuration(Box::new(err))
    }
}

const NON_PRODUCTION_MARKERS: &[&str] = &[
    "staging",
    "stage",
    "stg",
    "homolog",
    "homologacao",
    "preprod",
    "dev",
    "development",
    "test",
    "testing",
    "sandbox",
    "local",
    "localhost",
];

const PRODUCTION_MARKERS: &[&str] = &["prod", "production"];

fn find_local_host_marker(host: &str) -> Option<&'static str> {
    let normalized = host.trim().to_ascii_lowercase();
    if normalized == "localhost" || normalized.ends_with(".localhost") {
        return Some("localhost");
    }
    if normalized == "127.0.0.1" || normalized.starts_with("127.") {
        return Some("127.0.0.1");
    }
    if normalized == "::1" || normalized == "[::1]" {
        return Some("::1");
    }
    if normalized == "0.0.0.0" {
        return Some("0.0.0.0");
    }
    None
}

fn find_env_marker(value: &str, markers: &[&'static str]) -> Option<&'static str> {
    let lower = value.to_ascii_lowercase();
    for raw_token in lower.split(|c: char| !c.is_ascii_alphanumeric()) {
        if raw_token.is_empty() {
            continue;
        }
        let base_token = raw_token.trim_end_matches(|c: char| c.is_ascii_digit());
        for &marker in markers {
            if raw_token == marker
                || base_token == marker
                || raw_token.strip_suffix("db") == Some(marker)
                || raw_token.strip_prefix("db") == Some(marker)
            {
                return Some(marker);
            }
        }
    }
    None
}

/// Valida fail-closed se `database_url` é compatível com o ambiente de execução `env`.
///
/// Regras:
/// - `Production` (incluindo `ARKHE_ENV` ausente/desconhecido): rejeita `host`, `database` ou
///   `username` com marcadores de `staging`/`stage`/`stg`/`homolog`/`homologacao`/`preprod`/
///   `dev`/`development`/`test`/`testing`/`sandbox`/`local`/`localhost` ou endereços locais
///   (`localhost`/`127.0.0.1`/`::1`).
/// - `Staging`: rejeita `host`, `database` ou `username` com marcadores `prod`/`production`.
/// - `Development`: rejeita `host`, `database` ou `username` com marcadores `prod`/`production`
///   e permite bancos locais e de teste.
pub fn validate_database_url_environment(
    env: RuntimeDbEnv,
    database_url: &str,
) -> Result<(), DatabaseUrlEnvError> {
    let opts =
        PgConnectOptions::from_str(database_url).map_err(|_| DatabaseUrlEnvError::InvalidUrl {
            env,
            reason: "URL de conexão PostgreSQL inválida".to_string(),
        })?;

    let host = opts.get_host();
    let database = opts.get_database().unwrap_or("");
    let username = opts.get_username();

    match env {
        RuntimeDbEnv::Production => {
            if let Some(marker) = find_local_host_marker(host) {
                return Err(DatabaseUrlEnvError::EnvironmentMismatch {
                    env,
                    component: "host",
                    marker,
                });
            }
            for (component, value) in [
                ("host", host),
                ("database", database),
                ("username", username),
            ] {
                if let Some(marker) = find_env_marker(value, NON_PRODUCTION_MARKERS) {
                    return Err(DatabaseUrlEnvError::EnvironmentMismatch {
                        env,
                        component,
                        marker,
                    });
                }
            }
        }
        RuntimeDbEnv::Staging | RuntimeDbEnv::Development => {
            for (component, value) in [
                ("host", host),
                ("database", database),
                ("username", username),
            ] {
                if let Some(marker) = find_env_marker(value, PRODUCTION_MARKERS) {
                    return Err(DatabaseUrlEnvError::EnvironmentMismatch {
                        env,
                        component,
                        marker,
                    });
                }
            }
        }
    }

    Ok(())
}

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

/// Par de pools PostgreSQL segregados para escrita (`rw`) e leitura (`ro`).
#[derive(Clone, Debug)]
pub struct PgReadWritePools {
    pub write: PgPool,
    pub read: PgPool,
}

/// Contrato de configuração do pool PostgreSQL compatível com PgBouncer `poolMode: transaction`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PgPoolConfig {
    pub max_connections: u32,
    pub statement_cache_capacity: usize,
    pub acquire_timeout: Option<Duration>,
    pub runtime_env: RuntimeDbEnv,
}

impl PgPoolConfig {
    /// Cria uma configuração com `statement_cache_capacity = 0` por padrão (seguro para PgBouncer)
    /// e `runtime_env = RuntimeDbEnv::Production` (fail-closed).
    pub const fn new(max_connections: u32) -> Self {
        Self {
            max_connections,
            statement_cache_capacity: DEFAULT_PG_STATEMENT_CACHE_CAPACITY,
            acquire_timeout: None,
            runtime_env: RuntimeDbEnv::Production,
        }
    }

    /// Cria uma configuração a partir do ambiente (`ARKHE_PG_TRANSACTION_POOLING` /
    /// `ARKHE_PG_STATEMENT_CACHE_CAPACITY` / `ARKHE_ENV`), mantendo `0` e `Production`
    /// como padrões seguros fail-closed.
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
        let runtime_env = RuntimeDbEnv::from_lookup(&lookup);
        Self {
            max_connections,
            statement_cache_capacity: resolve_statement_cache_capacity_with(lookup),
            acquire_timeout: None,
            runtime_env,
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

    /// Define explicitamente o ambiente de execução para validação fail-closed de `DATABASE_URL`
    /// (útil para injeção controlada de `RuntimeDbEnv::Development` em testes unitários).
    pub const fn with_runtime_env(mut self, runtime_env: RuntimeDbEnv) -> Self {
        self.runtime_env = runtime_env;
        self
    }

    /// Constrói [`PgConnectOptions`] validando `ARKHE_ENV` vs `database_url` (fail-closed)
    /// e aplicando `statement_cache_capacity` configurada.
    pub fn connect_options(&self, database_url: &str) -> Result<PgConnectOptions, sqlx::Error> {
        validate_database_url_environment(self.runtime_env, database_url)?;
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

    /// Abre um par de [`PgPool`] (`write` e `read`) validando ambas as URLs fail-closed
    /// com [`validate_database_url_environment`] antes de estabelecer qualquer conexão.
    pub async fn connect_read_write(
        &self,
        write_database_url: &str,
        read_database_url: &str,
    ) -> Result<PgReadWritePools, sqlx::Error> {
        let write_opts = self.connect_options(write_database_url)?;
        let read_opts = self.connect_options(read_database_url)?;

        let mut write_pool_opts = PgPoolOptions::new().max_connections(self.max_connections);
        let mut read_pool_opts = PgPoolOptions::new().max_connections(self.max_connections);
        if let Some(timeout) = self.acquire_timeout {
            write_pool_opts = write_pool_opts.acquire_timeout(timeout);
            read_pool_opts = read_pool_opts.acquire_timeout(timeout);
        }

        let write = write_pool_opts.connect_with(write_opts).await?;
        let read = read_pool_opts.connect_with(read_opts).await?;
        Ok(PgReadWritePools { write, read })
    }

    /// Cria um par de [`PgPool`] lazy (`write` e `read`) validando ambas as URLs fail-closed
    /// com [`validate_database_url_environment`].
    pub fn connect_read_write_lazy(
        &self,
        write_database_url: &str,
        read_database_url: &str,
    ) -> Result<PgReadWritePools, sqlx::Error> {
        let write_opts = self.connect_options(write_database_url)?;
        let read_opts = self.connect_options(read_database_url)?;

        let mut write_pool_opts = PgPoolOptions::new().max_connections(self.max_connections);
        let mut read_pool_opts = PgPoolOptions::new().max_connections(self.max_connections);
        if let Some(timeout) = self.acquire_timeout {
            write_pool_opts = write_pool_opts.acquire_timeout(timeout);
            read_pool_opts = read_pool_opts.acquire_timeout(timeout);
        }

        Ok(PgReadWritePools {
            write: write_pool_opts.connect_lazy_with(write_opts),
            read: read_pool_opts.connect_lazy_with(read_opts),
        })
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
        let default_cfg =
            PgPoolConfig::from_env_with(16, |_| None).with_runtime_env(RuntimeDbEnv::Development);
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
            ENV_ARKHE_ENV => Some("development".to_string()),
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
            ENV_ARKHE_ENV => Some("development".to_string()),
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

    #[test]
    fn production_env_rejects_staging_database_url_fail_closed() {
        assert_eq!(RuntimeDbEnv::from_env_value(None), RuntimeDbEnv::Production);
        assert_eq!(
            RuntimeDbEnv::from_env_value(Some("desconhecido")),
            RuntimeDbEnv::Production
        );

        let staging_urls = [
            "postgres://arkhe:secret@pg-staging.arkhe.internal:5432/arkhe",
            "postgres://arkhe:secret@pg.arkhe.internal:5432/arkhe_staging",
            "postgres://arkhe_stg:secret@pg.arkhe.internal:5432/arkhe",
            "postgres://arkhe:secret@db.stage.arkhe.internal:5432/arkhe",
            "postgres://arkhe:secret@dev-pg.arkhe.internal:5432/arkhe",
            "postgres://arkhe:secret@pg.arkhe.internal:5432/arkhe_development",
            "postgres://arkhe:secret@pg.arkhe.internal:5432/arkhe_test",
            "postgres://arkhe:secret@sandbox-pg.arkhe.internal:5432/arkhe",
            "postgres://arkhe:secret@localhost:5432/arkhe",
            "postgres://arkhe:secret@127.0.0.1:5432/arkhe",
        ];

        for url in staging_urls {
            let err = validate_database_url_environment(RuntimeDbEnv::Production, url).expect_err(
                &format!("Production deve rejeitar fail-closed a URL não produtiva: {url}"),
            );
            assert!(
                matches!(
                    err,
                    DatabaseUrlEnvError::EnvironmentMismatch {
                        env: RuntimeDbEnv::Production,
                        ..
                    }
                ),
                "erro inesperado para {url}: {err:?}"
            );

            // PgPoolConfig com ARKHE_ENV ausente também deve falhar fechado
            let cfg = PgPoolConfig::from_env_with(4, |_| None);
            assert!(
                cfg.connect_options(url).is_err(),
                "PgPoolConfig::connect_options deve rejeitar {url} quando ARKHE_ENV está ausente"
            );
        }

        // URL produtiva válida deve ser aceita em Production
        validate_database_url_environment(
            RuntimeDbEnv::Production,
            "postgres://arkhe:secret@arkhe-postgres-pooler-rw:6432/arkhe",
        )
        .expect("URL produtiva válida deve ser aceita em Production");
    }

    #[test]
    fn staging_env_rejects_production_database_url_fail_closed() {
        assert_eq!(
            RuntimeDbEnv::from_env_value(Some("staging")),
            RuntimeDbEnv::Staging
        );

        let prod_urls = [
            "postgres://arkhe:secret@pg-prod.arkhe.internal:5432/arkhe",
            "postgres://arkhe:secret@pg.arkhe.internal:5432/arkhe_production",
            "postgres://arkhe:secret@prod01.db.internal:5432/arkhe",
        ];

        for url in prod_urls {
            let err = validate_database_url_environment(RuntimeDbEnv::Staging, url).expect_err(
                &format!("Staging deve rejeitar fail-closed a URL produtiva: {url}"),
            );
            assert!(
                matches!(
                    err,
                    DatabaseUrlEnvError::EnvironmentMismatch {
                        env: RuntimeDbEnv::Staging,
                        ..
                    }
                ),
                "erro inesperado para {url}: {err:?}"
            );

            let cfg = PgPoolConfig::from_env_with(4, |k| match k {
                ENV_ARKHE_ENV => Some("staging".to_string()),
                _ => None,
            });
            assert!(
                cfg.connect_options(url).is_err(),
                "PgPoolConfig::connect_options deve rejeitar {url} em ARKHE_ENV=staging"
            );
        }

        // URL de staging deve ser aceita em Staging
        validate_database_url_environment(
            RuntimeDbEnv::Staging,
            "postgres://arkhe:secret@pg-staging.arkhe.internal:5432/arkhe_staging",
        )
        .expect("URL de staging válida deve ser aceita em Staging");

        // Development rejeita prod explícito e permite bancos locais/de teste
        assert!(validate_database_url_environment(
            RuntimeDbEnv::Development,
            "postgres://arkhe:secret@pg-prod.arkhe.internal:5432/arkhe",
        )
        .is_err());
        validate_database_url_environment(
            RuntimeDbEnv::Development,
            "postgres://arkhe_dev:secret@127.0.0.1:5432/arkhe_test",
        )
        .expect("Development deve permitir banco local/de teste");
    }

    #[test]
    fn production_env_rejects_homolog_and_preprod_markers_fail_closed() {
        let cases = [
            (
                "postgres://arkhe:secret@pg-homolog.arkhe.internal:5432/arkhe",
                "host",
                "homolog",
            ),
            (
                "postgres://arkhe:secret@pg.arkhe.internal:5432/arkhe_homologacao",
                "database",
                "homologacao",
            ),
            (
                "postgres://arkhe_preprod:secret@pg.arkhe.internal:5432/arkhe",
                "username",
                "preprod",
            ),
            (
                "postgres://arkhe:secret@preprod-pg.arkhe.internal:5432/arkhe",
                "host",
                "preprod",
            ),
        ];

        for (url, expected_component, expected_marker) in cases {
            let err = validate_database_url_environment(RuntimeDbEnv::Production, url).expect_err(
                &format!("Production deve rejeitar fail-closed a URL não produtiva: {url}"),
            );
            assert_eq!(
                err,
                DatabaseUrlEnvError::EnvironmentMismatch {
                    env: RuntimeDbEnv::Production,
                    component: expected_component,
                    marker: expected_marker,
                }
            );

            // PgPoolConfig com ARKHE_ENV ausente também deve falhar fechado
            let cfg = PgPoolConfig::from_env_with(4, |_| None);
            assert!(
                cfg.connect_options(url).is_err(),
                "PgPoolConfig::connect_options deve rejeitar {url} quando ARKHE_ENV está ausente"
            );

            // Em Staging, os marcadores de homologação/preprod devem ser aceitos
            validate_database_url_environment(RuntimeDbEnv::Staging, url)
                .expect("Staging deve aceitar URLs com marcadores homolog/homologacao/preprod");
        }
    }

    #[test]
    fn non_production_envs_reject_production_username_fail_closed() {
        let cases = [
            (
                "postgres://arkhe_prod:secret@pg-staging.arkhe.internal:5432/arkhe_staging",
                "prod",
            ),
            (
                "postgres://production_writer:secret@pg-staging.arkhe.internal:5432/arkhe_staging",
                "production",
            ),
            ("postgres://prod01:secret@127.0.0.1:5432/arkhe_dev", "prod"),
        ];

        for (env, env_str) in [
            (RuntimeDbEnv::Staging, "staging"),
            (RuntimeDbEnv::Development, "development"),
        ] {
            for (url, expected_marker) in cases {
                let err = validate_database_url_environment(env, url).expect_err(&format!(
                    "{env} deve rejeitar fail-closed username produtivo em: {url}"
                ));
                assert_eq!(
                    err,
                    DatabaseUrlEnvError::EnvironmentMismatch {
                        env,
                        component: "username",
                        marker: expected_marker,
                    }
                );

                let cfg = PgPoolConfig::from_env_with(4, |k| match k {
                    ENV_ARKHE_ENV => Some(env_str.to_string()),
                    _ => None,
                });
                assert!(
                    cfg.connect_options(url).is_err(),
                    "PgPoolConfig::connect_options deve rejeitar {url} em ARKHE_ENV={env_str}"
                );
            }
        }
    }

    #[test]
    fn production_env_rejects_homolog_homologacao_and_preprod_markers() {
        let cases = [
            (
                "postgres://arkhe:secret@pg-homolog.arkhe.internal:5432/arkhe",
                "host",
                "homolog",
            ),
            (
                "postgres://arkhe:secret@pg.arkhe.internal:5432/arkhe_homologacao",
                "database",
                "homologacao",
            ),
            (
                "postgres://arkhe_preprod:secret@pg.arkhe.internal:5432/arkhe",
                "username",
                "preprod",
            ),
            (
                "postgres://arkhe:secret@pg-preprod.arkhe.internal:5432/arkhe",
                "host",
                "preprod",
            ),
            (
                "postgres://arkhe_homolog:secret@pg.arkhe.internal:5432/arkhe",
                "username",
                "homolog",
            ),
            (
                "postgres://arkhe:secret@homologacao.arkhe.internal:5432/arkhe",
                "host",
                "homologacao",
            ),
        ];

        for (url, expected_component, expected_marker) in cases {
            let Err(err) = validate_database_url_environment(RuntimeDbEnv::Production, url) else {
                panic!(
                    "Production deve rejeitar fail-closed o marcador '{expected_marker}': {url}"
                );
            };
            assert_eq!(
                err,
                DatabaseUrlEnvError::EnvironmentMismatch {
                    env: RuntimeDbEnv::Production,
                    component: expected_component,
                    marker: expected_marker,
                }
            );

            // Em Staging, URLs de homolog/homologacao/preprod permanecem válidas (sem falso positivo em preprod)
            if let Err(err) = validate_database_url_environment(RuntimeDbEnv::Staging, url) {
                panic!(
                    "Staging deve aceitar URL de homologação/pré-produção válida ({url}): {err:?}"
                );
            }
        }
    }

    #[test]
    fn staging_and_development_reject_production_username_fail_closed() {
        let cases = [
            (
                RuntimeDbEnv::Staging,
                "staging",
                "postgres://arkhe_prod:secret@pg-staging.arkhe.internal:5432/arkhe_staging",
                "prod",
            ),
            (
                RuntimeDbEnv::Staging,
                "homolog",
                "postgres://production:secret@pg-homolog.arkhe.internal:5432/arkhe_homolog",
                "production",
            ),
            (
                RuntimeDbEnv::Development,
                "development",
                "postgres://arkhe_prod:secret@127.0.0.1:5432/arkhe_dev",
                "prod",
            ),
            (
                RuntimeDbEnv::Development,
                "dev",
                "postgres://arkhe_production:secret@localhost:5432/arkhe_test",
                "production",
            ),
        ];

        for (env, env_raw, url, expected_marker) in cases {
            let Err(err) = validate_database_url_environment(env, url) else {
                panic!(
                    "{env} deve rejeitar fail-closed username com marcador '{expected_marker}': {url}"
                );
            };
            assert_eq!(
                err,
                DatabaseUrlEnvError::EnvironmentMismatch {
                    env,
                    component: "username",
                    marker: expected_marker,
                }
            );

            let cfg = PgPoolConfig::from_env_with(4, |k| match k {
                ENV_ARKHE_ENV => Some(env_raw.to_string()),
                _ => None,
            });
            assert!(
                cfg.connect_options(url).is_err(),
                "PgPoolConfig::connect_options deve rejeitar username produtivo em ARKHE_ENV={env_raw}: {url}"
            );
        }
    }

    #[tokio::test]
    async fn connect_read_write_lazy_validates_both_urls_fail_closed() {
        assert_eq!(ENV_DATABASE_READ_URL, "DATABASE_READ_URL");

        let prod_cfg = PgPoolConfig::from_env_with(8, |_| None);
        assert_eq!(prod_cfg.runtime_env, RuntimeDbEnv::Production);

        let valid_prod_rw = "postgres://arkhe:secret@arkhe-postgres-pooler-rw:6432/arkhe";
        let valid_prod_ro = "postgres://arkhe:secret@arkhe-postgres-pooler-ro:6432/arkhe";

        // Production rejeita URL de leitura com staging ou localhost mesmo com escrita válida
        for bad_read_url in [
            "postgres://arkhe:secret@pg-staging.arkhe.internal:6432/arkhe",
            "postgres://arkhe:secret@localhost:6432/arkhe",
        ] {
            let err = prod_cfg
                .connect_read_write_lazy(valid_prod_rw, bad_read_url)
                .expect_err(&format!(
                    "Production deve rejeitar read_url não produtiva: {bad_read_url}"
                ));
            assert!(
                err.to_string().contains("FAIL_CLOSED"),
                "erro esperado deve sinalizar FAIL_CLOSED, obtido: {err}"
            );
        }

        // Production rejeita URL de escrita não produtiva mesmo com leitura válida
        let err = prod_cfg
            .connect_read_write_lazy(
                "postgres://arkhe:secret@localhost:6432/arkhe",
                valid_prod_ro,
            )
            .expect_err("Production deve rejeitar write_url localhost");
        assert!(err.to_string().contains("FAIL_CLOSED"));

        // Staging rejeita URL produtiva tanto na escrita quanto na leitura
        let staging_cfg = PgPoolConfig::from_env_with(8, |k| match k {
            ENV_ARKHE_ENV => Some("staging".to_string()),
            _ => None,
        });
        let valid_staging_rw = "postgres://arkhe:secret@pg-staging-rw.arkhe.internal:6432/arkhe";
        let valid_staging_ro = "postgres://arkhe:secret@pg-staging-ro.arkhe.internal:6432/arkhe";
        let prod_url = "postgres://arkhe:secret@pg-prod.arkhe.internal:6432/arkhe";

        assert!(
            staging_cfg
                .connect_read_write_lazy(valid_staging_rw, prod_url)
                .is_err(),
            "Staging deve rejeitar read_url produtiva"
        );
        assert!(
            staging_cfg
                .connect_read_write_lazy(prod_url, valid_staging_ro)
                .is_err(),
            "Staging deve rejeitar write_url produtiva"
        );

        // Par produtivo válido (rw + ro) cria PgReadWritePools lazy com sucesso
        let pools = prod_cfg
            .connect_read_write_lazy(valid_prod_rw, valid_prod_ro)
            .expect("Par produtivo rw + ro válido deve criar PgReadWritePools lazy");
        let _write_pool: &PgPool = &pools.write;
        let _read_pool: &PgPool = &pools.read;
    }

    #[tokio::test]
    async fn connect_read_write_rejects_mismatched_env_urls_before_network() {
        let prod_cfg = PgPoolConfig::from_env_with(4, |_| None);
        let valid_prod_rw = "postgres://arkhe:secret@arkhe-postgres-pooler-rw:6432/arkhe";
        let valid_prod_ro = "postgres://arkhe:secret@arkhe-postgres-pooler-ro:6432/arkhe";

        // Production rejeita staging/localhost na URL de leitura e na de escrita antes de conectar
        for (rw_url, ro_url) in [
            (
                valid_prod_rw,
                "postgres://arkhe:secret@pg-staging.arkhe.internal:6432/arkhe",
            ),
            (
                valid_prod_rw,
                "postgres://arkhe:secret@localhost:6432/arkhe",
            ),
            (
                "postgres://arkhe:secret@pg-staging.arkhe.internal:6432/arkhe",
                valid_prod_ro,
            ),
        ] {
            let err = prod_cfg
                .connect_read_write(rw_url, ro_url)
                .await
                .expect_err("Production deve rejeitar fail-closed antes de abrir conexão");
            assert!(
                err.to_string().contains("FAIL_CLOSED"),
                "erro esperado FAIL_CLOSED, obtido: {err}"
            );
        }

        // Staging rejeita URL prod antes de abrir conexão
        let staging_cfg = PgPoolConfig::from_env_with(4, |k| match k {
            ENV_ARKHE_ENV => Some("staging".to_string()),
            _ => None,
        });
        let err = staging_cfg
            .connect_read_write(
                "postgres://arkhe:secret@pg-staging-rw.arkhe.internal:6432/arkhe",
                "postgres://arkhe:secret@pg-prod.arkhe.internal:6432/arkhe",
            )
            .await
            .expect_err("Staging deve rejeitar read_url prod fail-closed");
        assert!(err.to_string().contains("FAIL_CLOSED"));
    }
}
