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

/// Valida que o payload JSON de `/readyz` ou IPC Unix reporta `ready == true`
/// e inclui cada componente declarado em `required_components` com estado `"ready"`.
pub fn validate_required_components(
    body: &str,
    required_components: &[String],
) -> Result<(), String> {
    if required_components.is_empty() {
        return Ok(());
    }
    let payload: serde_json::Value = serde_json::from_str(body.trim())
        .map_err(|e| format!("resposta de prontidão não é JSON válido: {e}"))?;

    if payload.get("ready").and_then(|v| v.as_bool()) != Some(true) {
        return Err("resposta de prontidão não reporta 'ready: true'".into());
    }

    let components = payload
        .get("components")
        .and_then(|v| v.as_object())
        .or_else(|| {
            payload
                .get("health")
                .and_then(|h| h.get("components"))
                .and_then(|v| v.as_object())
        })
        .ok_or_else(|| "resposta de prontidão não contém mapa 'components'".to_string())?;

    for required in required_components {
        match components.get(required).and_then(|v| v.as_str()) {
            Some("ready") => {}
            Some(other) => {
                return Err(format!(
                    "componente obrigatório '{required}' indisponível na resposta de prontidão (estado='{other}')"
                ));
            }
            None => {
                return Err(format!(
                    "componente obrigatório '{required}' ausente na resposta de prontidão"
                ));
            }
        }
    }

    Ok(())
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
                required_components,
            } => Arc::new(http::HttpProber::new(
                spec.name.clone(),
                spec.scope,
                timeout,
                url.clone(),
                method.clone(),
                *expected_status_min,
                *expected_status_max,
                expected_body_contains.clone(),
                required_components.clone(),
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
                required_components,
            } => Arc::new(unix::UnixProber::new(
                spec.name.clone(),
                spec.scope,
                timeout,
                path.clone(),
                payload.clone(),
                expected_response_contains.clone(),
                required_components.clone(),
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
