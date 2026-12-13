use crate::{
    config::{validate_readonly_sql_query, ProbeScope},
    probers::{ProbeOutcome, Prober},
};
use async_trait::async_trait;
use std::time::Duration;
use tokio_postgres::NoTls;

pub struct PostgresProber {
    name: String,
    scope: ProbeScope,
    timeout: Duration,
    dsn: Option<String>,
    dsn_env: Option<String>,
    query: String,
}

impl PostgresProber {
    pub fn new(
        name: String,
        scope: ProbeScope,
        timeout: Duration,
        dsn: Option<String>,
        dsn_env: Option<String>,
        query: String,
    ) -> Result<Self, String> {
        validate_readonly_sql_query(&query)?;
        Ok(Self {
            name,
            scope,
            timeout,
            dsn,
            dsn_env,
            query,
        })
    }

    fn resolve_dsn(&self) -> Result<String, String> {
        if let Some(var) = &self.dsn_env {
            let val = std::env::var(var)
                .map_err(|_| format!("variavel de ambiente '{var}' ausente para sonda Postgres"))?;
            let trimmed = val.trim().to_owned();
            if trimmed.is_empty() {
                return Err(format!("variavel de ambiente '{var}' vazia"));
            }
            return Ok(trimmed);
        }
        if let Some(dsn) = &self.dsn {
            let trimmed = dsn.trim().to_owned();
            if !trimmed.is_empty() {
                return Ok(trimmed);
            }
        }
        Err("nenhum DSN PostgreSQL configurado".into())
    }
}

#[async_trait]
impl Prober for PostgresProber {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "postgres"
    }

    fn scope(&self) -> ProbeScope {
        self.scope
    }

    fn timeout(&self) -> Duration {
        self.timeout
    }

    async fn check(&self) -> ProbeOutcome {
        let dsn = match self.resolve_dsn() {
            Ok(d) => d,
            Err(err) => return ProbeOutcome::fail(err),
        };

        let (client, connection) = match tokio_postgres::connect(&dsn, NoTls).await {
            Ok(pair) => pair,
            Err(_) => {
                // Nunca expor o DSN nem credenciais na resposta HTTP.
                return ProbeOutcome::fail("falha ao conectar ao PostgreSQL");
            }
        };

        let conn_handle = tokio::spawn(async move {
            let _ = connection.await;
        });

        let outcome = match client.simple_query(&self.query).await {
            Ok(_) => ProbeOutcome::ok("SELECT 1 ok"),
            Err(_) => ProbeOutcome::fail("consulta de saude PostgreSQL falhou"),
        };

        drop(client);
        conn_handle.abort();
        outcome
    }
}
