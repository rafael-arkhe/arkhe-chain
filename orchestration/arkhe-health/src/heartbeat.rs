//! Rastreamento atômico de batimentos (heartbeat) e leases de workers em segundo plano.

use crate::{ComponentStatus, HealthCheck};
use async_trait::async_trait;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Lease atômico monotônico para monitorar progresso de loops ou workers em segundo plano.
#[derive(Debug)]
pub struct HeartbeatLease {
    origin: Instant,
    max_age_ms: u64,
    last_beat_ms: AtomicU64,
    healthy: AtomicBool,
}

impl HeartbeatLease {
    /// Cria um novo lease já inicializado com batimento no instante de criação.
    pub fn new(max_age: Duration) -> Arc<Self> {
        let max_age_ms = u64::try_from(max_age.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        Arc::new(Self {
            origin: Instant::now(),
            max_age_ms,
            last_beat_ms: AtomicU64::new(0),
            healthy: AtomicBool::new(true),
        })
    }

    /// Cria um lease que inicia degradado até receber o primeiro `beat()`.
    pub fn new_pending(max_age: Duration) -> Arc<Self> {
        let lease = Self::new(max_age);
        lease.healthy.store(false, Ordering::SeqCst);
        lease
    }

    fn elapsed_since_origin_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Registra progresso bem-sucedido do worker e marca o lease como saudável.
    pub fn beat(&self) {
        let now = self.elapsed_since_origin_ms();
        self.last_beat_ms.store(now, Ordering::SeqCst);
        self.healthy.store(true, Ordering::SeqCst);
    }

    /// Marca explicitamente o worker como indisponível (ex.: erro de conexão ou relay).
    pub fn mark_unhealthy(&self) {
        self.healthy.store(false, Ordering::SeqCst);
    }

    /// Retorna `true` se o lease estiver saudável e dentro do limite `max_age`.
    pub fn is_healthy(&self) -> bool {
        if !self.healthy.load(Ordering::SeqCst) {
            return false;
        }
        let now = self.elapsed_since_origin_ms();
        let last = self.last_beat_ms.load(Ordering::SeqCst);
        now.saturating_sub(last) <= self.max_age_ms
    }

    /// Retorna o intervalo configurado de expiração.
    pub fn max_age(&self) -> Duration {
        Duration::from_millis(self.max_age_ms)
    }
}

/// Sonda de saúde baseada em [`HeartbeatLease`].
pub struct HeartbeatCheck {
    name: String,
    lease: Arc<HeartbeatLease>,
}

impl HeartbeatCheck {
    pub fn new(name: impl Into<String>, lease: Arc<HeartbeatLease>) -> Self {
        Self {
            name: name.into(),
            lease,
        }
    }
}

#[async_trait]
impl HealthCheck for HeartbeatCheck {
    fn name(&self) -> &str {
        &self.name
    }

    async fn check(&self) -> ComponentStatus {
        ComponentStatus::from_ready(self.lease.is_healthy())
    }
}

/// Handle tipado de prontidão para daemons com proteção fail-closed contra
/// inicialização pendente, travamento silencioso (`max_age`), erros consecutivos
/// e drenagem de encerramento.
#[derive(Debug)]
pub struct DaemonReadinessHandle {
    lease: Arc<HeartbeatLease>,
    max_consecutive_errors: u32,
    consecutive_errors: AtomicU32,
    bound: AtomicBool,
    draining: AtomicBool,
}

impl DaemonReadinessHandle {
    /// Cria um handle em estado pendente (indisponível) até o primeiro ciclo
    /// saudável (`record_success`) ou confirmação de bind (`mark_bound`).
    pub fn new_pending(max_age: Duration, max_consecutive_errors: u32) -> Arc<Self> {
        Arc::new(Self {
            lease: HeartbeatLease::new_pending(max_age),
            max_consecutive_errors: max_consecutive_errors.max(1),
            consecutive_errors: AtomicU32::new(0),
            bound: AtomicBool::new(false),
            draining: AtomicBool::new(false),
        })
    }

    /// Registra conclusão de ciclo saudável, zera erros consecutivos e renova o heartbeat.
    pub fn record_success(&self) {
        if self.draining.load(Ordering::SeqCst) {
            return;
        }
        self.consecutive_errors.store(0, Ordering::SeqCst);
        self.lease.beat();
    }

    /// Registra falha ou estagnação de ciclo; marca indisponível ao atingir o limiar.
    pub fn record_failure(&self) {
        let errors = self
            .consecutive_errors
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1);
        if errors >= self.max_consecutive_errors {
            self.lease.mark_unhealthy();
        }
    }

    /// Confirma que o listener de socket do daemon foi vinculado com sucesso.
    pub fn mark_bound(&self) {
        if self.draining.load(Ordering::SeqCst) {
            return;
        }
        self.consecutive_errors.store(0, Ordering::SeqCst);
        self.bound.store(true, Ordering::SeqCst);
        self.lease.beat();
    }

    /// Marca o daemon em drenagem de encerramento (falha fechada permanente).
    pub fn mark_draining(&self) {
        self.draining.store(true, Ordering::SeqCst);
        self.bound.store(false, Ordering::SeqCst);
        self.lease.mark_unhealthy();
    }

    /// Retorna `true` apenas quando o daemon está pronto e fora de drenagem/falha/estagnação.
    pub fn is_ready(&self) -> bool {
        if self.draining.load(Ordering::SeqCst) {
            return false;
        }
        if self.consecutive_errors.load(Ordering::SeqCst) >= self.max_consecutive_errors {
            return false;
        }
        if self.bound.load(Ordering::SeqCst) {
            return true;
        }
        self.lease.is_healthy()
    }

    /// Retorna o contador atual de erros consecutivos.
    pub fn consecutive_errors(&self) -> u32 {
        self.consecutive_errors.load(Ordering::SeqCst)
    }

    /// Retorna o limiar configurado de erros consecutivos antes de derrubar prontidão.
    pub fn max_consecutive_errors(&self) -> u32 {
        self.max_consecutive_errors
    }

    /// Retorna o tempo máximo configurado sem batimento antes de expirar prontidão.
    pub fn max_age(&self) -> Duration {
        self.lease.max_age()
    }

    /// Retorna `true` se o handle já entrou em drenagem de encerramento.
    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::SeqCst)
    }

    /// Constrói o adaptador [`DaemonReadinessCheck`] associado a este handle.
    pub fn health_check(self: &Arc<Self>, name: impl Into<String>) -> DaemonReadinessCheck {
        DaemonReadinessCheck::new(name, Arc::clone(self))
    }
}

/// Sonda de saúde baseada em [`DaemonReadinessHandle`].
pub struct DaemonReadinessCheck {
    name: String,
    handle: Arc<DaemonReadinessHandle>,
}

impl DaemonReadinessCheck {
    /// Cria uma nova sonda [`HealthCheck`] a partir de um [`DaemonReadinessHandle`].
    pub fn new(name: impl Into<String>, handle: Arc<DaemonReadinessHandle>) -> Self {
        Self {
            name: name.into(),
            handle,
        }
    }
}

#[async_trait]
impl HealthCheck for DaemonReadinessCheck {
    fn name(&self) -> &str {
        &self.name
    }

    async fn check(&self) -> ComponentStatus {
        ComponentStatus::from_ready(self.handle.is_ready())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HealthRegistry;

    #[tokio::test]
    async fn heartbeat_lease_expires_when_worker_stalls() {
        let lease = HeartbeatLease::new(Duration::from_millis(40));
        let registry = HealthRegistry::new("worker-svc")
            .with_check(HeartbeatCheck::new("kafka_relay", Arc::clone(&lease)));

        assert!(registry.readiness().await.ready);

        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(!registry.readiness().await.ready);

        lease.beat();
        assert!(registry.readiness().await.ready);

        lease.mark_unhealthy();
        assert!(!registry.readiness().await.ready);
    }
}
