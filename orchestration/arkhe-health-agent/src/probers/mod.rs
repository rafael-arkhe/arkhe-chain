//! Sondas externas plugaveis para HTTP, TCP, Unix socket, PostgreSQL e heartbeat.

pub mod heartbeat;
pub mod http;
pub mod postgres;
pub mod tcp;
pub mod unix;

use crate::config::{ProbeScope, ProbeSpec, ProbeTarget};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::{sync::Arc, time::Duration};

/// Limite maximo (64 KiB) para leitura do corpo HTTP em sondas de saude (*fail-closed*).
pub const MAX_HTTP_PROBE_BODY_BYTES: usize = 64 * 1024;

/// Limite maximo (64 KiB) para leitura de resposta em sondas de socket Unix (*fail-closed*).
pub const MAX_UNIX_PROBE_RESPONSE_BYTES: usize = 64 * 1024;

/// Limite maximo (4 KiB) para leitura do arquivo de heartbeat (*fail-closed*).
pub const MAX_HEARTBEAT_FILE_BYTES: usize = 4 * 1024;

/// Tolerancia maxima (em segundos) para clock skew futuro em timestamps de heartbeat.
pub const MAX_HEARTBEAT_FUTURE_SKEW_SECS: i64 = 5;

/// Resultado retornado por um `Prober` individual antes de receber metadados de latencia.
#[derive(Debug, Clone)]
pub struct ProbeOutcome {
    pub ok: bool,
    pub detail: String,
}

impl ProbeOutcome {
    pub fn ok(detail: impl Into<String>) -> Self {
        Self {
            ok: true,
            detail: detail.into(),
        }
    }

    pub fn fail(detail: impl Into<String>) -> Self {
        Self {
            ok: false,
            detail: detail.into(),
        }
    }
}

/// Resultado estruturado exposto em JSON por `/healthz` e `/readyz`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResult {
    pub name: String,
    pub kind: String,
    pub scope: ProbeScope,
    pub ok: bool,
    pub latency_ms: u64,
    pub checked_at: i64,
    pub detail: String,
}

/// Contrato plugavel de sonda externa.
#[async_trait]
pub trait Prober: Send + Sync {
    fn name(&self) -> &str;
    fn kind(&self) -> &'static str;
    fn scope(&self) -> ProbeScope;
    fn timeout(&self) -> Duration;
    async fn check(&self) -> ProbeOutcome;
}

/// Constroi todas as sondas configuradas a partir do manifesto declarativo.
pub fn build_probers(specs: &[ProbeSpec]) -> Result<Vec<Arc<dyn Prober>>, String> {
    let mut out: Vec<Arc<dyn Prober>> = Vec::with_capacity(specs.len());
    for spec in specs {
        let timeout = Duration::from_millis(spec.timeout_ms);
        let prober: Arc<dyn Prober> = match &spec.target {
            ProbeTarget::Http {
                url,
                method,
                expected_status_min,
                expected_status_max,
                expected_body_contains,
            } => Arc::new(http::HttpProber::new(
                spec.name.clone(),
                spec.scope,
                timeout,
                url.clone(),
                method.clone(),
                *expected_status_min,
                *expected_status_max,
                expected_body_contains.clone(),
            )?),
            ProbeTarget::Tcp { address } => Arc::new(tcp::TcpProber::new(
                spec.name.clone(),
                spec.scope,
                timeout,
                address.clone(),
            )),
            ProbeTarget::Unix {
                path,
                payload,
                expected_response_contains,
            } => Arc::new(unix::UnixProber::new(
                spec.name.clone(),
                spec.scope,
                timeout,
                path.clone(),
                payload.clone(),
                expected_response_contains.clone(),
            )),
            ProbeTarget::Postgres {
                dsn,
                dsn_env,
                query,
            } => Arc::new(postgres::PostgresProber::new(
                spec.name.clone(),
                spec.scope,
                timeout,
                dsn.clone(),
                dsn_env.clone(),
                query.clone(),
            )?),
            ProbeTarget::Heartbeat { path, max_age_secs } => {
                Arc::new(heartbeat::HeartbeatProber::new(
                    spec.name.clone(),
                    spec.scope,
                    timeout,
                    path.clone(),
                    *max_age_secs,
                ))
            }
        };
        out.push(prober);
    }
    Ok(out)
}
