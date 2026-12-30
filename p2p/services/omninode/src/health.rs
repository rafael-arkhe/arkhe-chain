//! Monitoramento de saúde do `omninode` com `arkhe-health`, `HeartbeatLease`
//! e servidor HTTP administrativo em loopback (`/healthz` e `/readyz`).

use crate::admission::ReputationStakeAdmissionPolicy;
use crate::privacy_overlay::{OverlayProbe, PrivacyMode, PrivacyOverlayPolicy};
use crate::server::OmniNodeServer;
use arkhe_health::heartbeat::{HeartbeatCheck, HeartbeatLease};
use arkhe_health::{AsyncHealthCheck, ComponentStatus, HealthRegistry, SyncHealthCheck};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;

/// Janela padrão de expiração do lease de batimento do loop de aceite TCP.
pub const DEFAULT_HEARTBEAT_MAX_AGE: Duration = Duration::from_secs(15);

/// Timeout explícito aplicado à sonda assíncrona de saúde do `chunk_storage`.
pub const DEFAULT_STORAGE_HEALTH_TIMEOUT: Duration = arkhe_health::DEFAULT_CHECK_TIMEOUT;

/// Snapshot de vivacidade (`/healthz`) exposto pelo `omninode`, incluindo os indicadores
/// auditáveis `p4_strict_aead` (imposição AEAD P4 no armazenamento de chunks), o status honesto
/// do backend distribuído P4 (IPFS Kubo / Filecoin Lotus) e `kya_handshake_required`
/// (imposição fail-closed do handshake P0 KYA/BSL).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OmniNodeHealthSnapshot {
    pub service: String,
    pub status: String,
    pub alive: bool,
    pub p4_strict_aead: bool,
    pub p4_storage_backend: String,
    pub p4_ipfs_kubo_configured: bool,
    pub p4_filecoin_lotus_configured: bool,
    pub kya_handshake_required: bool,
}

/// Monitor de saúde e prontidão do `omninode` apoiado por [`HealthRegistry`] e [`HeartbeatLease`].
#[derive(Clone)]
pub struct OmniNodeHealthMonitor {
    listener_ready: Arc<AtomicBool>,
    accept_loop_lease: Arc<HeartbeatLease>,
    heartbeat_interval: Duration,
    p4_strict_aead: bool,
    p4_storage_backend: String,
    p4_ipfs_kubo_configured: bool,
    p4_filecoin_lotus_configured: bool,
    kya_handshake_required: bool,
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

impl OmniNodeHealthMonitor {
    /// Cria o monitor de saúde com a janela padrão de batimento (`15s`).
    pub fn new(server: &OmniNodeServer) -> Self {
        Self::build(server, DEFAULT_HEARTBEAT_MAX_AGE, None, None)
    }

    /// Cria o monitor de saúde opcionalmente exigindo snapshot anti-Sybil pronto em `/readyz`.
    pub fn with_admission_snapshot_check(
        server: &OmniNodeServer,
        policy: Arc<ReputationStakeAdmissionPolicy>,
        require_snapshot: bool,
    ) -> Self {
        let required_policy = require_snapshot.then_some(policy);
        Self::build(server, DEFAULT_HEARTBEAT_MAX_AGE, required_policy, None)
    }

    /// Cria o monitor de saúde com snapshot anti-Sybil opcional e sonda fail-closed de
    /// overlay de privacidade Tor/WireGuard em `/readyz` quando `privacy_policy.mode != Standard`.
    pub fn with_admission_and_privacy_overlay(
        server: &OmniNodeServer,
        policy: Arc<ReputationStakeAdmissionPolicy>,
        require_snapshot: bool,
        privacy_policy: PrivacyOverlayPolicy,
        overlay_probe: Arc<dyn OverlayProbe>,
    ) -> Self {
        let required_policy = require_snapshot.then_some(policy);
        let overlay = (privacy_policy.mode != PrivacyMode::Standard)
            .then_some((privacy_policy, overlay_probe));
        Self::build(server, DEFAULT_HEARTBEAT_MAX_AGE, required_policy, overlay)
    }

    /// Cria o monitor de saúde com uma janela customizada de expiração do lease de batimento.
    pub fn with_heartbeat_max_age(server: &OmniNodeServer, max_age: Duration) -> Self {
        Self::build(server, max_age, None, None)
    }

    fn build(
        server: &OmniNodeServer,
        max_age: Duration,
        required_admission_policy: Option<Arc<ReputationStakeAdmissionPolicy>>,
        privacy_overlay: Option<(PrivacyOverlayPolicy, Arc<dyn OverlayProbe>)>,
    ) -> Self {
        let listener_ready = Arc::new(AtomicBool::new(false));
        let accept_loop_lease = HeartbeatLease::new_pending(max_age);
        let heartbeat_interval = (max_age / 3).max(Duration::from_millis(10));

        let listener_flag = Arc::clone(&listener_ready);
        let storage = server.storage.clone();
        let p4_strict_aead = storage.is_p4_strict_aead();
        let p4_ipfs_kubo_configured = server.has_distributed_p4_backend();
        let p4_filecoin_lotus_configured = server.is_filecoin_lotus_configured();
        let p4_storage_backend = match (p4_ipfs_kubo_configured, p4_filecoin_lotus_configured) {
            (true, true) => "kubo_ipfs_lotus_filecoin".to_string(),
            (true, false) => "kubo_ipfs".to_string(),
            (false, _) => "local_sqlite_wal".to_string(),
        };
        let kya_handshake_required = server.require_kya_handshake();
        let router_server = server.clone();

        let mut registry = HealthRegistry::new("omninode")
            .with_check(SyncHealthCheck::new("listener", move || {
                listener_flag.load(Ordering::SeqCst)
            }))
            .with_check(HeartbeatCheck::new(
                "accept_loop",
                Arc::clone(&accept_loop_lease),
            ))
            .with_check(AsyncHealthCheck::new("chunk_storage", move || {
                let storage = storage.clone();
                async move {
                    let healthy = tokio::time::timeout(
                        DEFAULT_STORAGE_HEALTH_TIMEOUT,
                        storage.is_healthy_async(),
                    )
                    .await
                    .unwrap_or(false);
                    ComponentStatus::from_ready(healthy)
                }
            }))
            .with_check(AsyncHealthCheck::new("inference_router", move || {
                let server = router_server.clone();
                async move { ComponentStatus::from_ready(server.is_router_healthy().await) }
            }));

        if let Some(policy) = required_admission_policy {
            registry = registry.with_check(SyncHealthCheck::new("admission_snapshot", move || {
                policy.is_snapshot_ready()
            }));
        }

        let privacy_overlay = privacy_overlay.or_else(|| {
            let policy = server.privacy_overlay_policy();
            (policy.mode != PrivacyMode::Standard).then(|| (policy.clone(), server.overlay_probe()))
        });

        if let Some((overlay_policy, overlay_probe)) = privacy_overlay {
            registry = registry.with_check(AsyncHealthCheck::new("privacy_overlay", move || {
                let overlay_policy = overlay_policy.clone();
                let overlay_probe = Arc::clone(&overlay_probe);
                async move {
                    let ready = match overlay_probe.probe(&overlay_policy).await {
                        Ok(health) => health.is_healthy(),
                        Err(err) => {
                            tracing::warn!(
                                service = "omninode",
                                mode = %overlay_policy.mode,
                                error = %err,
                                "Sonda fail-closed de overlay de privacidade indisponível em /readyz"
                            );
                            false
                        }
                    };
                    ComponentStatus::from_ready(ready)
                }
            }));
        }

        let registry = Arc::new(registry);

        Self {
            listener_ready,
            accept_loop_lease,
            heartbeat_interval,
            p4_strict_aead,
            p4_storage_backend,
            p4_ipfs_kubo_configured,
            p4_filecoin_lotus_configured,
            kya_handshake_required,
            registry,
        }
    }

    /// Retorna `true` quando o armazenamento do `omninode` impõe P4 AEAD estrito.
    pub fn p4_strict_aead(&self) -> bool {
        self.p4_strict_aead
    }

    /// Retorna `true` quando o `omninode` impõe handshake P0 KYA/BSL fail-closed.
    pub fn kya_handshake_required(&self) -> bool {
        self.kya_handshake_required
    }

    /// Retorna o snapshot de vivacidade (`/healthz`) incluindo os estados auditáveis
    /// `p4_strict_aead`, `kya_handshake_required` e a configuração honesta do backend P4
    /// distribuído (Kubo/Lotus).
    pub fn health_snapshot(&self) -> OmniNodeHealthSnapshot {
        let liveness = self.registry.liveness();
        OmniNodeHealthSnapshot {
            service: liveness.service,
            status: liveness.status,
            alive: liveness.alive,
            p4_strict_aead: self.p4_strict_aead,
            p4_storage_backend: self.p4_storage_backend.clone(),
            p4_ipfs_kubo_configured: self.p4_ipfs_kubo_configured,
            p4_filecoin_lotus_configured: self.p4_filecoin_lotus_configured,
            kya_handshake_required: self.kya_handshake_required,
        }
    }

    /// Retorna o [`HealthRegistry`] compartilhado do `omninode`.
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

/// Inicia o servidor HTTP administrativo em loopback servindo `/healthz`, `/readyz` e `/metrics`.
/// Rejeita endereços que não sejam loopback (`InvalidInput`).
pub async fn spawn_loopback_health_server(
    bind_addr: SocketAddr,
    registry: Arc<HealthRegistry>,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let app =
        arkhe_observability::instrument_router(arkhe_health::axum::router(registry), "omninode");
    arkhe_health::axum::spawn_loopback_router(bind_addr, app).await
}

/// Inicia o servidor HTTP administrativo em loopback vinculado a um [`OmniNodeHealthMonitor`],
/// expondo `p4_strict_aead` no JSON de `/healthz` além de `/readyz` e `/metrics`.
/// Rejeita endereços que não sejam loopback (`InvalidInput`).
pub async fn spawn_loopback_health_server_for_monitor(
    bind_addr: SocketAddr,
    monitor: &OmniNodeHealthMonitor,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let monitor_for_healthz = monitor.clone();
    let health_router = arkhe_health::axum::router_with_liveness(monitor.registry(), move || {
        monitor_for_healthz.health_snapshot()
    });
    let app = arkhe_observability::instrument_router(health_router, "omninode");
    arkhe_health::axum::spawn_loopback_router(bind_addr, app).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::ChunkStorage;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::sync::oneshot;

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
        let server = OmniNodeServer::new(
            ChunkStorage::new(),
            "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
            libp2p_identity::Keypair::generate_ed25519(),
            Arc::new(arkhe_p2p_guard::DenyAllAdmissionPolicy),
        );
        let monitor =
            OmniNodeHealthMonitor::with_heartbeat_max_age(&server, Duration::from_millis(200));
        let (health_addr, health_handle) =
            spawn_loopback_health_server("127.0.0.1:0".parse().unwrap(), monitor.registry())
                .await
                .unwrap();

        // 1. Before listener binding: /healthz is 200, /readyz is 503 with listener unavailable.
        let (status, body) = get_probe(health_addr, "/healthz").await;
        assert_eq!(status, 200);
        assert_eq!(body["alive"], true);
        assert_eq!(body["status"], "ok");
        assert_eq!(body["service"], "omninode");

        let (status, body) = get_probe(health_addr, "/readyz").await;
        assert_eq!(status, 503);
        assert_eq!(body["ready"], false);
        assert_eq!(body["components"]["listener"], "unavailable");
        assert_eq!(body["components"]["accept_loop"], "unavailable");
        assert_eq!(body["components"]["chunk_storage"], "ready");
        assert_eq!(body["components"]["inference_router"], "ready");

        // 2. Bind libp2p listener and run event loop -> /readyz becomes 200 with all components ready.
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let (bound_tx, bound_rx) = oneshot::channel();
        let server_task = tokio::spawn({
            let server = server.clone();
            let monitor = monitor.clone();
            async move {
                server
                    .serve_until_with_health_and_addr(shutdown_rx, &monitor, Some(bound_tx))
                    .await
            }
        });

        let _ = bound_rx.await.expect("libp2p listener bound");

        let (status, body) = get_probe(health_addr, "/readyz").await;
        assert_eq!(status, 200);
        assert_eq!(body["ready"], true);
        assert_eq!(body["components"]["listener"], "ready");
        assert_eq!(body["components"]["accept_loop"], "ready");
        assert_eq!(body["components"]["chunk_storage"], "ready");
        assert_eq!(body["components"]["inference_router"], "ready");

        // 3. Stopping the event loop marks /readyz 503 immediately while /healthz stays 200.
        let _ = shutdown_tx.send(());
        server_task.await.expect("server join").expect("clean exit");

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
        let server = OmniNodeServer::new(
            ChunkStorage::new(),
            "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
            libp2p_identity::Keypair::generate_ed25519(),
            Arc::new(arkhe_p2p_guard::DenyAllAdmissionPolicy),
        );
        let monitor =
            OmniNodeHealthMonitor::with_heartbeat_max_age(&server, Duration::from_millis(60));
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
        assert_eq!(body["service"], "omninode");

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
        let server = OmniNodeServer::new(
            ChunkStorage::new(),
            "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
            libp2p_identity::Keypair::generate_ed25519(),
            Arc::new(arkhe_p2p_guard::DenyAllAdmissionPolicy),
        );
        let monitor = OmniNodeHealthMonitor::new(&server);
        let err = spawn_loopback_health_server("0.0.0.0:0".parse().unwrap(), monitor.registry())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn pos_healthz_reports_p4_encryption_enforcement() {
        use crate::storage::P4StorageMode;

        // 1. Modo P4 estrito (padrão): /healthz deve reportar p4_strict_aead = true.
        let strict_storage =
            ChunkStorage::in_memory_with_mode(P4StorageMode::StrictAead).expect("strict storage");
        let strict_server = OmniNodeServer::new(
            strict_storage,
            "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
            libp2p_identity::Keypair::generate_ed25519(),
            Arc::new(arkhe_p2p_guard::DenyAllAdmissionPolicy),
        );
        let strict_monitor = OmniNodeHealthMonitor::new(&strict_server);
        assert!(strict_monitor.p4_strict_aead());
        assert!(strict_monitor.health_snapshot().p4_strict_aead);

        let (strict_addr, strict_handle) = spawn_loopback_health_server_for_monitor(
            "127.0.0.1:0".parse().unwrap(),
            &strict_monitor,
        )
        .await
        .unwrap();

        let (status, body) = get_probe(strict_addr, "/healthz").await;
        assert_eq!(status, 200);
        assert_eq!(body["alive"], true);
        assert_eq!(body["status"], "ok");
        assert_eq!(body["service"], "omninode");
        assert_eq!(body["p4_strict_aead"], true);
        strict_handle.abort();

        // 2. Opt-out explícito (--allow-unencrypted-chunks): /healthz deve reportar p4_strict_aead = false.
        let legacy_storage =
            ChunkStorage::in_memory_with_mode(P4StorageMode::LegacyUnencryptedOptOut)
                .expect("legacy opt-out storage");
        let legacy_server = OmniNodeServer::new(
            legacy_storage,
            "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
            libp2p_identity::Keypair::generate_ed25519(),
            Arc::new(arkhe_p2p_guard::DenyAllAdmissionPolicy),
        );
        let legacy_monitor = OmniNodeHealthMonitor::new(&legacy_server);
        assert!(!legacy_monitor.p4_strict_aead());
        assert!(!legacy_monitor.health_snapshot().p4_strict_aead);

        let (legacy_addr, legacy_handle) = spawn_loopback_health_server_for_monitor(
            "127.0.0.1:0".parse().unwrap(),
            &legacy_monitor,
        )
        .await
        .unwrap();

        let (status, body) = get_probe(legacy_addr, "/healthz").await;
        assert_eq!(status, 200);
        assert_eq!(body["alive"], true);
        assert_eq!(body["status"], "ok");
        assert_eq!(body["service"], "omninode");
        assert_eq!(body["p4_strict_aead"], false);
        legacy_handle.abort();
    }
}
