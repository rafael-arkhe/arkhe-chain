//! Monitoramento de saúde do `hyperspace-node` com `arkhe-health`, `HeartbeatLease`
//! e servidor HTTP administrativo em loopback (`/healthz` e `/readyz`).

use crate::consensus::MysticetiConsensusEngine;
use arkhe_health::heartbeat::{HeartbeatCheck, HeartbeatLease};
use arkhe_health::{HealthRegistry, SyncHealthCheck};
use std::net::SocketAddr;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc,
};
use std::time::Duration;

/// Janela padrão de expiração do lease de batimento do loop de aceite TCP.
pub const DEFAULT_HEARTBEAT_MAX_AGE: Duration = Duration::from_secs(15);

/// Monitor de saúde e prontidão do `hyperspace-node` apoiado por [`HealthRegistry`] e [`HeartbeatLease`].
#[derive(Clone)]
pub struct HyperspaceHealthMonitor {
    listener_ready: Arc<AtomicBool>,
    accept_loop_lease: Arc<HeartbeatLease>,
    heartbeat_interval: Duration,
    registry: Arc<HealthRegistry>,
}

/// Guarda RAII que marca o loop de aceite como indisponível ao sair, falhar ou ser abortado.
pub struct AcceptLoopExitGuard {
    listener_ready: Arc<AtomicBool>,
    accept_loop_lease: Arc<HeartbeatLease>,
}

impl Drop for AcceptLoopExitGuard {
    fn drop(&mut self) {
        self.listener_ready.store(false, Ordering::SeqCst);
        self.accept_loop_lease.mark_unhealthy();
    }
}

impl HyperspaceHealthMonitor {
    /// Cria o monitor de saúde com a janela padrão de batimento (`15s`).
    pub fn new(engine: &MysticetiConsensusEngine) -> Self {
        Self::with_heartbeat_max_age(engine, DEFAULT_HEARTBEAT_MAX_AGE)
    }

    /// Cria o monitor de saúde com uma janela customizada de expiração do lease de batimento.
    pub fn with_heartbeat_max_age(engine: &MysticetiConsensusEngine, max_age: Duration) -> Self {
        let listener_ready = Arc::new(AtomicBool::new(false));
        let accept_loop_lease = HeartbeatLease::new_pending(max_age);
        let heartbeat_interval = (max_age / 3).max(Duration::from_millis(10));

        let listener_flag = Arc::clone(&listener_ready);
        let dag_engine = engine.clone();
        let replay_engine = engine.clone();

        let registry = Arc::new(
            HealthRegistry::new("hyperspace-node")
                .with_check(SyncHealthCheck::new("listener", move || {
                    listener_flag.load(Ordering::SeqCst)
                }))
                .with_check(HeartbeatCheck::new(
                    "accept_loop",
                    Arc::clone(&accept_loop_lease),
                ))
                .with_check(SyncHealthCheck::new("dag_state", move || {
                    dag_engine.is_dag_healthy()
                }))
                .with_check(SyncHealthCheck::new("replay_guard", move || {
                    replay_engine.is_replay_guard_healthy()
                })),
        );

        Self {
            listener_ready,
            accept_loop_lease,
            heartbeat_interval,
            registry,
        }
    }

    /// Retorna o [`HealthRegistry`] compartilhado do `hyperspace-node`.
    pub fn registry(&self) -> Arc<HealthRegistry> {
        Arc::clone(&self.registry)
    }

    /// Atualiza o estado de prontidão do listener TCP.
    pub fn set_listener_ready(&self, ready: bool) {
        self.listener_ready.store(ready, Ordering::SeqCst);
    }

    /// Registra um batimento bem-sucedido do loop de aceite TCP.
    pub fn beat(&self) {
        self.accept_loop_lease.beat();
    }

    /// Marca imediatamente o loop de aceite e o listener como indisponíveis.
    pub fn mark_unhealthy(&self) {
        self.listener_ready.store(false, Ordering::SeqCst);
        self.accept_loop_lease.mark_unhealthy();
    }

    /// Retorna o intervalo recomendado para batimentos periódicos do loop de aceite.
    pub fn heartbeat_interval(&self) -> Duration {
        self.heartbeat_interval
    }

    /// Retorna referência compartilhada ao [`HeartbeatLease`] do loop de aceite.
    pub fn heartbeat_lease(&self) -> Arc<HeartbeatLease> {
        Arc::clone(&self.accept_loop_lease)
    }

    /// Cria um guarda RAII que marca o loop de aceite como indisponível ao ser descartado.
    pub fn loop_exit_guard(&self) -> AcceptLoopExitGuard {
        AcceptLoopExitGuard {
            listener_ready: Arc::clone(&self.listener_ready),
            accept_loop_lease: Arc::clone(&self.accept_loop_lease),
        }
    }
}

/// Inicia o servidor HTTP administrativo em loopback servindo `/healthz` e `/readyz`.
/// Rejeita endereços que não sejam loopback (`InvalidInput`).
pub async fn spawn_loopback_health_server(
    bind_addr: SocketAddr,
    registry: Arc<HealthRegistry>,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    arkhe_health::axum::spawn_loopback_server(bind_addr, registry).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    async fn get_probe(addr: SocketAddr, path: &str) -> (u16, serde_json::Value) {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.unwrap();
        let (head, body) = raw.split_once("\r\n\r\n").unwrap();
        let status: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let json: serde_json::Value = serde_json::from_str(body.trim()).unwrap();
        (status, json)
    }

    #[tokio::test]
    async fn readyz_reflects_startup_steady_state_and_shutdown() {
        let engine = MysticetiConsensusEngine::new("node-health-test".into());
        let monitor =
            HyperspaceHealthMonitor::with_heartbeat_max_age(&engine, Duration::from_millis(200));
        let (health_addr, health_handle) =
            spawn_loopback_health_server("127.0.0.1:0".parse().unwrap(), monitor.registry())
                .await
                .unwrap();

        // 1. Before listener binding: /healthz is 200, /readyz is 503 with listener unavailable.
        let (status, body) = get_probe(health_addr, "/healthz").await;
        assert_eq!(status, 200);
        assert_eq!(body["alive"], true);
        assert_eq!(body["status"], "ok");
        assert_eq!(body["service"], "hyperspace-node");

        let (status, body) = get_probe(health_addr, "/readyz").await;
        assert_eq!(status, 503);
        assert_eq!(body["ready"], false);
        assert_eq!(body["components"]["listener"], "unavailable");
        assert_eq!(body["components"]["accept_loop"], "unavailable");
        assert_eq!(body["components"]["dag_state"], "ready");
        assert_eq!(body["components"]["replay_guard"], "ready");

        // 2. Bind listener and run accept loop -> /readyz becomes 200 with all components ready.
        let (_p2p_addr, accept_handle) = engine
            .bind_and_serve_with_health("127.0.0.1:0".parse().unwrap(), &monitor)
            .await
            .expect("bind and serve");

        let (status, body) = get_probe(health_addr, "/readyz").await;
        assert_eq!(status, 200);
        assert_eq!(body["ready"], true);
        assert_eq!(body["components"]["listener"], "ready");
        assert_eq!(body["components"]["accept_loop"], "ready");
        assert_eq!(body["components"]["dag_state"], "ready");
        assert_eq!(body["components"]["replay_guard"], "ready");

        // 3. Stopping the accept loop marks /readyz 503 immediately while /healthz stays 200.
        accept_handle.abort();
        let _ = accept_handle.await;

        let (status, body) = get_probe(health_addr, "/readyz").await;
        assert_eq!(status, 503);
        assert_eq!(body["ready"], false);
        assert_eq!(body["components"]["listener"], "unavailable");
        assert_eq!(body["components"]["accept_loop"], "unavailable");

        let (status, body) = get_probe(health_addr, "/healthz").await;
        assert_eq!(status, 200);
        assert_eq!(body["alive"], true);

        health_handle.abort();
    }

    #[tokio::test]
    async fn readyz_returns_503_when_accept_loop_heartbeat_stalls() {
        let engine = MysticetiConsensusEngine::new("node-stall-test".into());
        let monitor =
            HyperspaceHealthMonitor::with_heartbeat_max_age(&engine, Duration::from_millis(60));
        let (health_addr, health_handle) =
            spawn_loopback_health_server("127.0.0.1:0".parse().unwrap(), monitor.registry())
                .await
                .unwrap();

        // Simulate bound listener + initial beat without further beats (stalled accept loop).
        monitor.set_listener_ready(true);
        monitor.beat();

        let (status, body) = get_probe(health_addr, "/readyz").await;
        assert_eq!(status, 200);
        assert_eq!(body["ready"], true);
        assert_eq!(body["service"], "hyperspace-node");

        tokio::time::sleep(Duration::from_millis(90)).await;

        let (status, body) = get_probe(health_addr, "/readyz").await;
        assert_eq!(status, 503);
        assert_eq!(body["ready"], false);
        assert_eq!(body["components"]["accept_loop"], "unavailable");

        let (status, body) = get_probe(health_addr, "/healthz").await;
        assert_eq!(status, 200);
        assert_eq!(body["alive"], true);

        health_handle.abort();
    }

    #[tokio::test]
    async fn loopback_server_rejects_non_loopback_address() {
        let engine = MysticetiConsensusEngine::new("node-loopback-test".into());
        let monitor = HyperspaceHealthMonitor::new(&engine);
        let err = spawn_loopback_health_server("0.0.0.0:0".parse().unwrap(), monitor.registry())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn readyz_returns_503_when_heartbeat_expires_or_state_check_fails() {
        let check_ok = Arc::new(AtomicBool::new(true));
        let check_flag = check_ok.clone();
        let state = HyperspaceHealthState::new()
            .with_heartbeat_ttl(Duration::from_millis(30))
            .with_state_check(move || check_flag.load(Ordering::Acquire));

        let (addr, handle) =
            spawn_loopback_health_server("127.0.0.1:0".parse().unwrap(), state.clone())
                .await
                .unwrap();

        state.set_listener_bound(true);
        state.record_heartbeat();
        let (status, body) = get_probe(addr, "/readyz").await;
        assert_eq!(status, 200);
        assert_eq!(body["ready"], true);

        // State check fails -> 503
        check_ok.store(false, Ordering::Release);
        let (status, body) = get_probe(addr, "/readyz").await;
        assert_eq!(status, 503);
        assert_eq!(body["ready"], false);

        // State check recovers + fresh heartbeat -> 200
        check_ok.store(true, Ordering::Release);
        state.record_heartbeat();
        let (status, body) = get_probe(addr, "/readyz").await;
        assert_eq!(status, 200);
        assert_eq!(body["ready"], true);

        // Heartbeat expires -> 503
        tokio::time::sleep(Duration::from_millis(50)).await;
        let (status, body) = get_probe(addr, "/readyz").await;
        assert_eq!(status, 503);
        assert_eq!(body["ready"], false);

        handle.abort();
    }

    #[tokio::test]
    async fn spawn_loopback_health_server_rejects_non_loopback_addresses() {
        let state = HyperspaceHealthState::new();
        let err = spawn_loopback_health_server("0.0.0.0:0".parse().unwrap(), state.clone())
            .await
            .expect_err("0.0.0.0 must be rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

        let err = spawn_loopback_health_server("192.0.2.1:9101".parse().unwrap(), state)
            .await
            .expect_err("non-loopback IPv4 must be rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }
}
