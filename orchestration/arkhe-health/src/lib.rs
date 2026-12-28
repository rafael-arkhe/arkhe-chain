//! Crate compartilhado `arkhe-health` para sondas de vivacidade (`/healthz`) e
//! prontidão (`/readyz`) com timeouts estritos e adaptadores nativos de transporte.
//!
//! Todas as respostas públicas expõem apenas nomes grosseiros de componentes e
//! estados canônicos (`ready` ou `unavailable`), sem vazar credenciais, erros SQL
//! ou rastreamentos internos.

#[cfg(feature = "axum")]
pub mod axum;
#[cfg(feature = "heartbeat")]
pub mod heartbeat;
#[cfg(feature = "ipc")]
pub mod ipc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinSet;

/// Timeout padrão aplicado a cada sonda individual de dependência (1500 ms).
pub const DEFAULT_CHECK_TIMEOUT: Duration = Duration::from_millis(1500);

/// Estado grosseiro e seguro de um componente ou serviço.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComponentStatus {
    Ready,
    Unavailable,
}

impl ComponentStatus {
    /// Retorna `true` apenas quando o componente está pronto (`Ready`).
    pub fn is_ready(self) -> bool {
        matches!(self, Self::Ready)
    }

    /// Converte um booleano de prontidão para `ComponentStatus`.
    pub fn from_ready(ready: bool) -> Self {
        if ready {
            Self::Ready
        } else {
            Self::Unavailable
        }
    }
}

/// Relatório canônico de vivacidade (`/healthz`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LivenessReport {
    pub service: String,
    pub status: String,
    pub alive: bool,
}

/// Relatório canônico de prontidão (`/readyz` e IPC `health`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthReport {
    pub service: String,
    pub status: ComponentStatus,
    pub ready: bool,
    pub components: BTreeMap<String, ComponentStatus>,
}

/// Contrato assíncrono para uma sonda individual de dependência.
#[async_trait]
pub trait HealthCheck: Send + Sync {
    /// Nome grosseiro do componente verificado (ex.: `"postgres"`, `"kafka_relay"`).
    fn name(&self) -> &str;

    /// Executa a verificação de prontidão do componente.
    async fn check(&self) -> ComponentStatus;
}

/// Adaptador síncrono conveniente que implementa [`HealthCheck`] a partir de uma closure.
pub struct SyncHealthCheck<F> {
    name: String,
    check_fn: F,
}

impl<F> SyncHealthCheck<F>
where
    F: Fn() -> bool + Send + Sync,
{
    pub fn new(name: impl Into<String>, check_fn: F) -> Self {
        Self {
            name: name.into(),
            check_fn,
        }
    }
}

#[async_trait]
impl<F> HealthCheck for SyncHealthCheck<F>
where
    F: Fn() -> bool + Send + Sync,
{
    fn name(&self) -> &str {
        &self.name
    }

    async fn check(&self) -> ComponentStatus {
        ComponentStatus::from_ready((self.check_fn)())
    }
}

type BoxFutureStatus = Pin<Box<dyn Future<Output = ComponentStatus> + Send>>;

/// Adaptador assíncrono conveniente que implementa [`HealthCheck`] a partir de uma closure.
pub struct AsyncHealthCheck<F> {
    name: String,
    check_fn: F,
}

impl<F, Fut> AsyncHealthCheck<F>
where
    F: Fn() -> Fut + Send + Sync,
    Fut: Future<Output = ComponentStatus> + Send + 'static,
{
    pub fn new(name: impl Into<String>, check_fn: F) -> Self {
        Self {
            name: name.into(),
            check_fn,
        }
    }
}

#[async_trait]
impl<F, Fut> HealthCheck for AsyncHealthCheck<F>
where
    F: Fn() -> Fut + Send + Sync,
    Fut: Future<Output = ComponentStatus> + Send + 'static,
{
    fn name(&self) -> &str {
        &self.name
    }

    async fn check(&self) -> ComponentStatus {
        let fut: BoxFutureStatus = Box::pin((self.check_fn)());
        fut.await
    }
}

/// Registro central de sondas de saúde com timeout estrito por verificação.
#[derive(Clone)]
pub struct HealthRegistry {
    service: String,
    timeout: Duration,
    checks: Vec<Arc<dyn HealthCheck>>,
}

impl HealthRegistry {
    /// Cria um novo registro com timeout padrão de 1500 ms por sonda.
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            timeout: DEFAULT_CHECK_TIMEOUT,
            checks: Vec::new(),
        }
    }

    /// Define o timeout máximo por sonda individual.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Registra uma sonda de dependência (estilo mutável).
    pub fn register<C: HealthCheck + 'static>(&mut self, check: C) -> &mut Self {
        self.checks.push(Arc::new(check));
        self
    }

    /// Registra uma sonda já encapsulada em `Arc`.
    pub fn register_arc(&mut self, check: Arc<dyn HealthCheck>) -> &mut Self {
        self.checks.push(check);
        self
    }

    /// Registra uma sonda de dependência (estilo builder).
    pub fn with_check<C: HealthCheck + 'static>(mut self, check: C) -> Self {
        self.register(check);
        self
    }

    /// Retorna o nome do serviço associado ao registro.
    pub fn service_name(&self) -> &str {
        &self.service
    }

    /// Retorna o timeout configurado por sonda.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Relatório imediato de vivacidade do processo (sem executar sondas externas).
    pub fn liveness(&self) -> LivenessReport {
        LivenessReport {
            service: self.service.clone(),
            status: "ok".to_string(),
            alive: true,
        }
    }

    /// Executa todas as sondas registradas em paralelo com timeout limitado por sonda.
    pub async fn readiness(&self) -> HealthReport {
        let mut components = BTreeMap::new();
        let timeout = self.timeout;
        let mut set = JoinSet::new();
        #[cfg(feature = "axum")]
        let current_span = tracing::Span::current();

        for check in &self.checks {
            let check = Arc::clone(check);
            let probe = async move {
                let name = check.name().to_string();
                let status = match tokio::time::timeout(timeout, check.check()).await {
                    Ok(status) => status,
                    Err(_) => ComponentStatus::Unavailable,
                };
                (name, status)
            };
            #[cfg(feature = "axum")]
            {
                use tracing::Instrument;
                set.spawn(probe.instrument(current_span.clone()));
            }
            #[cfg(not(feature = "axum"))]
            {
                set.spawn(probe);
            }
        }

        while let Some(joined) = set.join_next().await {
            if let Ok((name, status)) = joined {
                components.insert(name, status);
            }
        }

        // Caso alguma tarefa tenha entrado em pânico (JoinError), garante falha fechada.
        for check in &self.checks {
            components
                .entry(check.name().to_string())
                .or_insert(ComponentStatus::Unavailable);
        }

        let ready = components.values().all(|status| status.is_ready());
        let status = ComponentStatus::from_ready(ready);
        HealthReport {
            service: self.service.clone(),
            status,
            ready,
            components,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct SlowCheck;

    #[async_trait]
    impl HealthCheck for SlowCheck {
        fn name(&self) -> &str {
            "slow_dep"
        }

        async fn check(&self) -> ComponentStatus {
            tokio::time::sleep(Duration::from_millis(250)).await;
            ComponentStatus::Ready
        }
    }

    #[tokio::test]
    async fn registry_reports_ready_when_all_checks_pass() {
        let registry = HealthRegistry::new("test-svc")
            .with_check(SyncHealthCheck::new("store", || true))
            .with_check(AsyncHealthCheck::new("rpc", || async {
                ComponentStatus::Ready
            }));

        let liveness = registry.liveness();
        assert!(liveness.alive);
        assert_eq!(liveness.status, "ok");

        let report = registry.readiness().await;
        assert!(report.ready);
        assert_eq!(report.status, ComponentStatus::Ready);
        assert_eq!(
            report.components.get("store"),
            Some(&ComponentStatus::Ready)
        );
        assert_eq!(report.components.get("rpc"), Some(&ComponentStatus::Ready));
    }

    #[tokio::test]
    async fn registry_reports_unavailable_when_any_check_fails_or_times_out() {
        let registry = HealthRegistry::new("test-svc")
            .with_timeout(Duration::from_millis(50))
            .with_check(SyncHealthCheck::new("store", || true))
            .with_check(SlowCheck);

        let report = registry.readiness().await;
        assert!(!report.ready);
        assert_eq!(report.status, ComponentStatus::Unavailable);
        assert_eq!(
            report.components.get("store"),
            Some(&ComponentStatus::Ready)
        );
        assert_eq!(
            report.components.get("slow_dep"),
            Some(&ComponentStatus::Unavailable)
        );
    }

    #[tokio::test]
    async fn serialized_report_exposes_only_coarse_statuses() {
        let registry =
            HealthRegistry::new("test-svc").with_check(SyncHealthCheck::new("postgres", || false));
        let report = registry.readiness().await;
        let json = serde_json::to_value(&report).expect("serialize report");
        assert_eq!(json["ready"], false);
        assert_eq!(json["status"], "unavailable");
        assert_eq!(json["components"]["postgres"], "unavailable");
    }

    #[cfg(feature = "axum")]
    #[tokio::test]
    async fn readiness_propagates_active_span_into_spawned_checks() {
        use std::collections::HashMap;
        use std::sync::Mutex;
        use tracing::Instrument;

        let _ = arkhe_telemetry::init("arkhe-health-span-test", "info").await;
        let observed = Arc::new(Mutex::new(Vec::<(&'static str, String)>::new()));
        let observed_check = Arc::clone(&observed);

        let registry = HealthRegistry::new("test-svc").with_check(AsyncHealthCheck::new(
            "traced_dep",
            move || {
                let observed = Arc::clone(&observed_check);
                async move {
                    *observed.lock().unwrap() = arkhe_telemetry::current_w3c_headers();
                    ComponentStatus::Ready
                }
            },
        ));

        let parent_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
        let mut incoming = HashMap::new();
        incoming.insert(
            "traceparent".to_string(),
            format!("00-{parent_trace_id}-00f067aa0ba902b7-01"),
        );
        let span = tracing::info_span!("test.health_registry.readiness");
        arkhe_telemetry::restore_parent(&span, &incoming);

        let report = registry.readiness().instrument(span).await;
        assert!(report.ready);

        let headers = observed.lock().unwrap();
        let tp = headers
            .iter()
            .find(|(name, _)| *name == "traceparent")
            .map(|(_, val)| val.as_str())
            .expect("readiness com feature axum deve propagar traceparent para sondas paralelas");
        assert!(
            tp.contains(parent_trace_id),
            "traceparent propagado deve preservar o trace_id pai, obtido: {tp}"
        );
    }
}
