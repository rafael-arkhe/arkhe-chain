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
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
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

/// Classificação de um portão de prontidão no contrato fail-closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadinessGateKind {
    /// Portão obrigatório fail-closed vinculado a uma dependência crítica de execução
    /// (ex.: `mcp_auth_token`, `ledger_dir`, `safety_epoch_lease`, `safety_plane`).
    Mandatory,
    /// Sonda auxiliar ou diagnóstica que compõe o relatório, mas não substitui
    /// o registro de ao menos um portão obrigatório.
    Auxiliary,
}

/// Erro retornado ao montar um [`HealthRegistry`] sob o contrato fail-closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadinessGateError {
    /// Nenhum portão obrigatório fail-closed foi registrado no builder.
    MissingMandatoryGates,
    /// Portões obrigatórios declarados em `require_gates` não foram registrados.
    UnregisteredMandatoryGates(Vec<String>),
    /// Nome de portão inválido (vazio ou contendo espaços em branco).
    InvalidGateName(String),
}

impl fmt::Display for ReadinessGateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingMandatoryGates => write!(
                f,
                "registro de prontidão fail-closed exige ao menos um portão obrigatório"
            ),
            Self::UnregisteredMandatoryGates(missing) => write!(
                f,
                "portões obrigatórios não registrados no contrato fail-closed: {}",
                missing.join(", ")
            ),
            Self::InvalidGateName(name) => {
                write!(f, "nome de portão de prontidão inválido: '{name}'")
            }
        }
    }
}

impl std::error::Error for ReadinessGateError {}

fn validate_gate_name(name: &str) -> Result<(), ReadinessGateError> {
    if name.trim().is_empty() || name.chars().any(char::is_whitespace) {
        return Err(ReadinessGateError::InvalidGateName(name.to_string()));
    }
    Ok(())
}

/// Descritor tipado de um portão de prontidão gerenciado por [`FailClosedHealthRegistryBuilder`].
#[derive(Clone)]
pub struct ReadinessGate {
    name: String,
    kind: ReadinessGateKind,
    check: Arc<dyn HealthCheck>,
}

impl ReadinessGate {
    /// Cria um portão obrigatório fail-closed a partir de qualquer [`HealthCheck`].
    pub fn mandatory<C: HealthCheck + 'static>(check: C) -> Self {
        let name = check.name().to_string();
        Self {
            name,
            kind: ReadinessGateKind::Mandatory,
            check: Arc::new(check),
        }
    }

    /// Cria um portão obrigatório fail-closed a partir de uma closure síncrona.
    pub fn mandatory_sync<F>(name: impl Into<String>, check_fn: F) -> Self
    where
        F: Fn() -> bool + Send + Sync + 'static,
    {
        Self::mandatory(SyncHealthCheck::new(name, check_fn))
    }

    /// Cria um portão obrigatório fail-closed a partir de uma closure assíncrona.
    pub fn mandatory_async<F, Fut>(name: impl Into<String>, check_fn: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ComponentStatus> + Send + 'static,
    {
        Self::mandatory(AsyncHealthCheck::new(name, check_fn))
    }

    /// Cria uma sonda auxiliar que não satisfaz por si só o contrato fail-closed.
    pub fn auxiliary<C: HealthCheck + 'static>(check: C) -> Self {
        let name = check.name().to_string();
        Self {
            name,
            kind: ReadinessGateKind::Auxiliary,
            check: Arc::new(check),
        }
    }

    /// Cria uma sonda auxiliar síncrona.
    pub fn auxiliary_sync<F>(name: impl Into<String>, check_fn: F) -> Self
    where
        F: Fn() -> bool + Send + Sync + 'static,
    {
        Self::auxiliary(SyncHealthCheck::new(name, check_fn))
    }

    /// Nome do componente associado ao portão.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Classificação do portão (`Mandatory` ou `Auxiliary`).
    pub fn kind(&self) -> ReadinessGateKind {
        self.kind
    }

    /// Retorna `true` quando o portão é obrigatório fail-closed.
    pub fn is_mandatory(&self) -> bool {
        matches!(self.kind, ReadinessGateKind::Mandatory)
    }
}

/// Construtor fail-closed de [`HealthRegistry`] que rejeita registros vazios,
/// somente estáticos/auxiliares ou sem todos os portões obrigatórios declarados.
pub struct FailClosedHealthRegistryBuilder {
    service: String,
    timeout: Duration,
    required_gates: BTreeSet<String>,
    gates: Vec<ReadinessGate>,
}

impl FailClosedHealthRegistryBuilder {
    fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            timeout: DEFAULT_CHECK_TIMEOUT,
            required_gates: BTreeSet::new(),
            gates: Vec::new(),
        }
    }

    /// Declara os nomes dos portões obrigatórios que precisam estar registrados no build.
    pub fn require_gates<I, S>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for name in names {
            self.required_gates.insert(name.into());
        }
        self
    }

    /// Define o timeout máximo por sonda individual.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Adiciona um [`ReadinessGate`] tipado ao builder.
    pub fn with_gate(mut self, gate: ReadinessGate) -> Self {
        self.gates.push(gate);
        self
    }

    /// Registra um portão obrigatório fail-closed.
    pub fn with_mandatory_check<C: HealthCheck + 'static>(self, check: C) -> Self {
        self.with_gate(ReadinessGate::mandatory(check))
    }

    /// Registra uma sonda auxiliar.
    pub fn with_auxiliary_check<C: HealthCheck + 'static>(self, check: C) -> Self {
        self.with_gate(ReadinessGate::auxiliary(check))
    }

    /// Valida o contrato fail-closed e constrói o [`HealthRegistry`].
    pub fn build(self) -> Result<HealthRegistry, ReadinessGateError> {
        for required in &self.required_gates {
            validate_gate_name(required)?;
        }

        let mut registered_mandatory = BTreeSet::new();
        let mut checks = Vec::with_capacity(self.gates.len());

        for gate in self.gates {
            validate_gate_name(gate.name())?;
            if gate.is_mandatory() {
                registered_mandatory.insert(gate.name().to_string());
            }
            checks.push(gate.check);
        }

        if registered_mandatory.is_empty() {
            return Err(ReadinessGateError::MissingMandatoryGates);
        }

        let missing: Vec<String> = self
            .required_gates
            .iter()
            .filter(|name| !registered_mandatory.contains(*name))
            .cloned()
            .collect();
        if !missing.is_empty() {
            return Err(ReadinessGateError::UnregisteredMandatoryGates(missing));
        }

        Ok(HealthRegistry {
            service: self.service,
            timeout: self.timeout,
            checks,
            mandatory_gates: registered_mandatory.into_iter().collect(),
            fail_closed: true,
        })
    }
}

/// Registro central de sondas de saúde com timeout estrito por verificação.
#[derive(Clone)]
pub struct HealthRegistry {
    service: String,
    timeout: Duration,
    checks: Vec<Arc<dyn HealthCheck>>,
    mandatory_gates: Vec<String>,
    fail_closed: bool,
}

impl HealthRegistry {
    /// Cria um novo registro com timeout padrão de 1500 ms por sonda.
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            timeout: DEFAULT_CHECK_TIMEOUT,
            checks: Vec::new(),
            mandatory_gates: Vec::new(),
            fail_closed: false,
        }
    }

    /// Cria um builder fail-closed que exige ao menos um [`ReadinessGate`] obrigatório.
    pub fn fail_closed(service: impl Into<String>) -> FailClosedHealthRegistryBuilder {
        FailClosedHealthRegistryBuilder::new(service)
    }

    /// Retorna os nomes dos portões obrigatórios registrados neste [`HealthRegistry`].
    pub fn mandatory_gates(&self) -> &[String] {
        &self.mandatory_gates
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

        for check in &self.checks {
            let check = Arc::clone(check);
            set.spawn(async move {
                let name = check.name().to_string();
                let status = match tokio::time::timeout(timeout, check.check()).await {
                    Ok(status) => status,
                    Err(_) => ComponentStatus::Unavailable,
                };
                (name, status)
            });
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

        let mandatory_ok = if self.fail_closed {
            !self.mandatory_gates.is_empty()
                && self
                    .mandatory_gates
                    .iter()
                    .all(|gate| matches!(components.get(gate), Some(ComponentStatus::Ready)))
        } else {
            true
        };

        let ready = mandatory_ok && components.values().all(|status| status.is_ready());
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

    #[tokio::test]
    async fn fail_closed_registry_rejects_missing_mandatory_gates() {
        // 1. Registro vazio deve ser rejeitado.
        let empty = HealthRegistry::fail_closed("svc").build();
        assert_eq!(empty.err(), Some(ReadinessGateError::MissingMandatoryGates));

        // 2. Registro contendo apenas sondas auxiliares/estáticas deve ser rejeitado.
        let aux_only = HealthRegistry::fail_closed("svc")
            .with_gate(ReadinessGate::auxiliary_sync("liveness", || true))
            .build();
        assert_eq!(
            aux_only.err(),
            Some(ReadinessGateError::MissingMandatoryGates)
        );

        // 3. Registro que declara portão obrigatório sem registrá-lo deve ser rejeitado.
        let missing_declared = HealthRegistry::fail_closed("svc")
            .require_gates(["mcp_auth_token", "ledger_dir"])
            .with_gate(ReadinessGate::mandatory_sync("ledger_dir", || true))
            .build();
        assert_eq!(
            missing_declared.err(),
            Some(ReadinessGateError::UnregisteredMandatoryGates(vec![
                "mcp_auth_token".to_string()
            ]))
        );

        // 4. Registro completo com portão obrigatório ativo reporta prontidão viva.
        let ok_flag = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let gate_flag = Arc::clone(&ok_flag);
        let registry = HealthRegistry::fail_closed("svc")
            .require_gates(["mcp_auth_token"])
            .with_gate(ReadinessGate::mandatory_sync("mcp_auth_token", move || {
                gate_flag.load(std::sync::atomic::Ordering::SeqCst)
            }))
            .with_gate(ReadinessGate::auxiliary_sync("json_rpc", || true))
            .build()
            .expect("registro fail-closed válido");
        assert_eq!(registry.mandatory_gates(), &["mcp_auth_token".to_string()]);

        let ready_report = registry.readiness().await;
        assert!(ready_report.ready);
        assert_eq!(
            ready_report.components.get("mcp_auth_token"),
            Some(&ComponentStatus::Ready)
        );

        ok_flag.store(false, std::sync::atomic::Ordering::SeqCst);
        let unready_report = registry.readiness().await;
        assert!(!unready_report.ready);
        assert_eq!(unready_report.status, ComponentStatus::Unavailable);
        assert_eq!(
            unready_report.components.get("mcp_auth_token"),
            Some(&ComponentStatus::Unavailable)
        );
    }
}
