//! Rastreamento atômico de batimentos (heartbeat) e leases de workers em segundo plano.

use crate::{ComponentStatus, HealthCheck};
use async_trait::async_trait;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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
