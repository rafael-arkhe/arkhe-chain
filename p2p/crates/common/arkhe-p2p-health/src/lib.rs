//! Helper compartilhado de sondas de saúde (`/healthz` e `/readyz`) para serviços P2P.
//!
//! Constrói sobre [`arkhe_health::HealthRegistry`], [`arkhe_health::axum::spawn_loopback_server`]
//! e [`arkhe_health::heartbeat::HeartbeatLease`], adicionando:
//! - [`TcpConnectHealthCheck`]: sonda ativa de conexão TCP em loopback contra o `SocketAddr`
//!   efetivamente vinculado pelo serviço, com timeout limitado inferior a [`DEFAULT_CHECK_TIMEOUT`]
//!   e cache breve com coalescência para evitar tempestades de sondas.
//! - [`P2pHealthBootstrap`] / [`P2pHealthServer`]: bootstrap reutilizável que inicia o servidor
//!   HTTP administrativo exclusivamente em loopback (`127.0.0.1` ou `::1`) e integra a sonda TCP,
//!   o lease de heartbeat do loop de aceite e verificações específicas de cada serviço.

use async_trait::async_trait;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::Mutex;

pub use arkhe_health::heartbeat::{HeartbeatCheck, HeartbeatLease};
pub use arkhe_health::{
    AsyncHealthCheck, ComponentStatus, HealthCheck, HealthRegistry, HealthReport, LivenessReport,
    SyncHealthCheck, DEFAULT_CHECK_TIMEOUT,
};

/// Timeout padrão da sonda TCP ativa (500 ms, estritamente inferior a `DEFAULT_CHECK_TIMEOUT`).
pub const DEFAULT_TCP_PROBE_TIMEOUT: Duration = Duration::from_millis(500);

/// Limite máximo permitido para o timeout da sonda TCP ativa (1000 ms < 1500 ms).
pub const MAX_TCP_PROBE_TIMEOUT: Duration = Duration::from_millis(1000);

/// Tempo padrão de cache do resultado da sonda TCP ativa para evitar tempestades de sondas.
pub const DEFAULT_PROBE_CACHE_TTL: Duration = Duration::from_millis(500);

/// Idade máxima padrão do lease de heartbeat do loop de aceite P2P.
pub const DEFAULT_HEARTBEAT_MAX_AGE: Duration = Duration::from_secs(15);

/// Nome padrão do componente de verificação do listener TCP ativo.
pub const DEFAULT_LISTENER_CHECK_NAME: &str = "tcp_listener";

/// Nome padrão do componente de verificação do heartbeat do loop de aceite.
pub const DEFAULT_HEARTBEAT_CHECK_NAME: &str = "accept_loop_heartbeat";

/// Endereço alvo dinâmico do listener TCP do serviço P2P.
///
/// Inicia sem endereço vinculado (`None`), fazendo a sonda retornar `unavailable`
/// até que o listener real do serviço seja vinculado e publicado via [`ListenerTarget::set`].
#[derive(Clone, Debug, Default)]
pub struct ListenerTarget {
    addr: Arc<RwLock<Option<SocketAddr>>>,
}

impl ListenerTarget {
    /// Cria um alvo ainda não vinculado (`None`).
    pub fn new_unbound() -> Self {
        Self::default()
    }

    /// Cria um alvo já vinculado a `addr`.
    pub fn from_addr(addr: SocketAddr) -> Self {
        Self {
            addr: Arc::new(RwLock::new(Some(addr))),
        }
    }

    /// Publica o endereço real retornado por `TcpListener::local_addr()`.
    pub fn set(&self, addr: SocketAddr) {
        if let Ok(mut guard) = self.addr.write() {
            *guard = Some(addr);
        }
    }

    /// Limpa o endereço vinculado (ex.: no encerramento do serviço), falhando fechado.
    pub fn clear(&self) {
        if let Ok(mut guard) = self.addr.write() {
            *guard = None;
        }
    }

    /// Retorna o endereço atualmente vinculado, ou `None` se não vinculado ou envenenado.
    pub fn get(&self) -> Option<SocketAddr> {
        self.addr.read().ok().and_then(|guard| *guard)
    }
}

/// Normaliza o endereço de escuta para um endereço loopback discável.
///
/// - `0.0.0.0:port` -> `127.0.0.1:port`
/// - `[::]:port` -> `[::1]:port`
/// - endereços loopback (`127.0.0.1`, `::1`, etc.) são mantidos como estão
/// - endereços não loopback e não wildcard são rejeitados (`None`, fail-closed)
pub fn normalize_loopback_target(addr: SocketAddr) -> Option<SocketAddr> {
    if addr.port() == 0 {
        return None;
    }
    match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            addr.port(),
        )),
        IpAddr::V6(ip) if ip.is_unspecified() => Some(SocketAddr::new(
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            addr.port(),
        )),
        ip if ip.is_loopback() => Some(addr),
        _ => None,
    }
}

type ProbeFuture = Pin<Box<dyn Future<Output = std::io::Result<()>> + Send>>;
type ProbeDialer = Arc<dyn Fn(SocketAddr) -> ProbeFuture + Send + Sync>;

fn default_tcp_dialer() -> ProbeDialer {
    Arc::new(|addr: SocketAddr| {
        Box::pin(async move {
            let stream = TcpStream::connect(addr).await?;
            drop(stream);
            Ok(())
        })
    })
}

fn clamp_probe_timeout(timeout: Duration) -> Duration {
    timeout
        .max(Duration::from_millis(1))
        .min(MAX_TCP_PROBE_TIMEOUT)
}

#[derive(Clone, Copy, Debug)]
struct CachedProbeResult {
    target: SocketAddr,
    status: ComponentStatus,
    checked_at: Instant,
}

/// Sonda de saúde ativa que realiza `TcpStream::connect` limitado em loopback
/// contra o `SocketAddr` real do serviço e armazena em cache breve o resultado.
pub struct TcpConnectHealthCheck {
    name: String,
    target: ListenerTarget,
    timeout: Duration,
    cache_ttl: Duration,
    cache: Mutex<Option<CachedProbeResult>>,
    dialer: ProbeDialer,
}

impl TcpConnectHealthCheck {
    /// Cria uma sonda TCP ativa apontando para um endereço fixo `addr`.
    pub fn new(name: impl Into<String>, addr: SocketAddr) -> Self {
        Self::with_target(name, ListenerTarget::from_addr(addr))
    }

    /// Cria uma sonda TCP ativa apontando para um [`ListenerTarget`] dinâmico.
    pub fn with_target(name: impl Into<String>, target: ListenerTarget) -> Self {
        Self {
            name: name.into(),
            target,
            timeout: DEFAULT_TCP_PROBE_TIMEOUT,
            cache_ttl: DEFAULT_PROBE_CACHE_TTL,
            cache: Mutex::new(None),
            dialer: default_tcp_dialer(),
        }
    }

    /// Configura o timeout por tentativa de conexão TCP (limitado a [`MAX_TCP_PROBE_TIMEOUT`]).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = clamp_probe_timeout(timeout);
        self
    }

    /// Configura o TTL do cache de resultado da sonda para limitar a taxa de conexões.
    pub fn with_cache_ttl(mut self, cache_ttl: Duration) -> Self {
        self.cache_ttl = cache_ttl;
        self
    }

    /// Retorna o timeout efetivo aplicado à conexão TCP (sempre `< DEFAULT_CHECK_TIMEOUT`).
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Retorna o TTL de cache configurado.
    pub fn cache_ttl(&self) -> Duration {
        self.cache_ttl
    }

    #[cfg(test)]
    fn with_dialer(mut self, dialer: ProbeDialer) -> Self {
        self.dialer = dialer;
        self
    }
}

#[async_trait]
impl HealthCheck for TcpConnectHealthCheck {
    fn name(&self) -> &str {
        &self.name
    }

    async fn check(&self) -> ComponentStatus {
        let Some(raw_addr) = self.target.get() else {
            return ComponentStatus::Unavailable;
        };
        let Some(dial_addr) = normalize_loopback_target(raw_addr) else {
            return ComponentStatus::Unavailable;
        };

        // Mantém o mutex assíncrono durante a verificação limitada para coalescer
        // requisições concorrentes de `/readyz` e evitar tempestades de sondas.
        let mut cache_guard = self.cache.lock().await;
        if !self.cache_ttl.is_zero() {
            if let Some(cached) = *cache_guard {
                if cached.target == dial_addr && cached.checked_at.elapsed() < self.cache_ttl {
                    return cached.status;
                }
            }
        }

        let status = match tokio::time::timeout(self.timeout, (self.dialer)(dial_addr)).await {
            Ok(Ok(())) => ComponentStatus::Ready,
            Ok(Err(_)) | Err(_) => ComponentStatus::Unavailable,
        };

        *cache_guard = Some(CachedProbeResult {
            target: dial_addr,
            status,
            checked_at: Instant::now(),
        });

        status
    }
}

/// Construtor compartilhado para iniciar o servidor HTTP administrativo de saúde P2P
/// em loopback com sonda TCP ativa, watchdog de heartbeat e verificações customizadas.
pub struct P2pHealthBootstrap {
    service_name: String,
    listener_check_name: String,
    heartbeat_check_name: String,
    tcp_probe_timeout: Duration,
    tcp_cache_ttl: Duration,
    heartbeat_max_age: Duration,
    registry_timeout: Duration,
    extra_checks: Vec<Arc<dyn HealthCheck>>,
}

impl P2pHealthBootstrap {
    /// Cria um novo bootstrap de saúde para o serviço P2P informado.
    pub fn new(service_name: impl Into<String>) -> Self {
        Self {
            service_name: service_name.into(),
            listener_check_name: DEFAULT_LISTENER_CHECK_NAME.to_string(),
            heartbeat_check_name: DEFAULT_HEARTBEAT_CHECK_NAME.to_string(),
            tcp_probe_timeout: DEFAULT_TCP_PROBE_TIMEOUT,
            tcp_cache_ttl: DEFAULT_PROBE_CACHE_TTL,
            heartbeat_max_age: DEFAULT_HEARTBEAT_MAX_AGE,
            registry_timeout: DEFAULT_CHECK_TIMEOUT,
            extra_checks: Vec::new(),
        }
    }

    /// Define o timeout da sonda TCP ativa (limitado a [`MAX_TCP_PROBE_TIMEOUT`]).
    pub fn with_tcp_probe_timeout(mut self, timeout: Duration) -> Self {
        self.tcp_probe_timeout = clamp_probe_timeout(timeout);
        self
    }

    /// Define o TTL de cache da sonda TCP ativa.
    pub fn with_tcp_cache_ttl(mut self, cache_ttl: Duration) -> Self {
        self.tcp_cache_ttl = cache_ttl;
        self
    }

    /// Define o tempo máximo de validade do [`HeartbeatLease`].
    pub fn with_heartbeat_max_age(mut self, max_age: Duration) -> Self {
        self.heartbeat_max_age = max_age;
        self
    }

    /// Registra uma verificação específica do serviço.
    pub fn with_check<C: HealthCheck + 'static>(mut self, check: C) -> Self {
        self.extra_checks.push(Arc::new(check));
        self
    }

    /// Registra uma verificação já encapsulada em `Arc`.
    pub fn with_check_arc(mut self, check: Arc<dyn HealthCheck>) -> Self {
        self.extra_checks.push(check);
        self
    }

    /// Inicia o servidor administrativo em loopback (`127.0.0.1` ou `::1`) via
    /// [`arkhe_health::axum::spawn_loopback_server`].
    pub async fn spawn(self, health_bind_addr: SocketAddr) -> std::io::Result<P2pHealthServer> {
        let listener_target = ListenerTarget::new_unbound();
        let heartbeat = HeartbeatLease::new_pending(self.heartbeat_max_age);

        let tcp_check =
            TcpConnectHealthCheck::with_target(self.listener_check_name, listener_target.clone())
                .with_timeout(self.tcp_probe_timeout)
                .with_cache_ttl(self.tcp_cache_ttl);

        let mut registry = HealthRegistry::new(self.service_name)
            .with_timeout(self.registry_timeout)
            .with_check(tcp_check)
            .with_check(HeartbeatCheck::new(
                self.heartbeat_check_name,
                Arc::clone(&heartbeat),
            ));

        for check in self.extra_checks {
            registry.register_arc(check);
        }

        let registry = Arc::new(registry);
        let (health_addr, task) =
            arkhe_health::axum::spawn_loopback_server(health_bind_addr, Arc::clone(&registry))
                .await?;

        Ok(P2pHealthServer {
            health_addr,
            listener_target,
            heartbeat,
            registry,
            task,
        })
    }
}

/// Handle do servidor administrativo de saúde P2P em execução.
pub struct P2pHealthServer {
    health_addr: SocketAddr,
    listener_target: ListenerTarget,
    heartbeat: Arc<HeartbeatLease>,
    registry: Arc<HealthRegistry>,
    task: tokio::task::JoinHandle<()>,
}

impl P2pHealthServer {
    /// Retorna o endereço real em loopback onde `/healthz` e `/readyz` estão escutando.
    pub fn health_addr(&self) -> SocketAddr {
        self.health_addr
    }

    /// Retorna o alvo dinâmico do listener TCP do serviço.
    pub fn listener_target(&self) -> ListenerTarget {
        self.listener_target.clone()
    }

    /// Retorna o [`HeartbeatLease`] compartilhado para atualização no loop de aceite.
    pub fn heartbeat(&self) -> Arc<HeartbeatLease> {
        Arc::clone(&self.heartbeat)
    }

    /// Retorna o [`HealthRegistry`] subjacente.
    pub fn registry(&self) -> Arc<HealthRegistry> {
        Arc::clone(&self.registry)
    }

    /// Publica o `SocketAddr` real vinculado pelo serviço para a sonda TCP ativa.
    pub fn set_listener_addr(&self, addr: SocketAddr) {
        self.listener_target.set(addr);
    }

    /// Remove o `SocketAddr` vinculado (fazendo `/readyz` falhar fechado imediatamente).
    pub fn clear_listener_addr(&self) {
        self.listener_target.clear();
    }

    /// Registra um batimento saudável no [`HeartbeatLease`].
    pub fn beat(&self) {
        self.heartbeat.beat();
    }

    /// Marca explicitamente o [`HeartbeatLease`] como indisponível.
    pub fn mark_unhealthy(&self) {
        self.heartbeat.mark_unhealthy();
    }

    /// Encerra a tarefa do servidor HTTP administrativo.
    pub fn abort(&self) {
        self.task.abort();
    }
}

impl Drop for P2pHealthServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Calcula o intervalo recomendado de batimento a partir do `max_age` do lease.
pub fn recommended_heartbeat_interval(lease: &HeartbeatLease) -> Duration {
    let third = lease.max_age() / 3;
    third.max(Duration::from_millis(10))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn http_get_json(addr: SocketAddr, path: &str) -> (u16, serde_json::Value) {
        let mut stream = TcpStream::connect(addr).await.expect("connect health");
        let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.expect("write req");
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.expect("read resp");
        let (head, body) = raw.split_once("\r\n\r\n").expect("http split");
        let status: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let json: serde_json::Value = serde_json::from_str(body.trim()).expect("parse json");
        (status, json)
    }

    #[tokio::test]
    async fn tcp_connect_check_succeeds_for_listening_loopback_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_addr = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let check =
            TcpConnectHealthCheck::new("tcp_listener", local_addr).with_cache_ttl(Duration::ZERO);
        assert!(check.timeout() < DEFAULT_CHECK_TIMEOUT);
        assert_eq!(check.check().await, ComponentStatus::Ready);

        accept_task.abort();
    }

    #[tokio::test]
    async fn tcp_connect_check_normalizes_unspecified_ipv4_to_loopback() {
        let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
        let local_addr = listener.local_addr().unwrap();
        assert!(local_addr.ip().is_unspecified());
        let accept_task = tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let check =
            TcpConnectHealthCheck::new("tcp_listener", local_addr).with_cache_ttl(Duration::ZERO);
        assert_eq!(check.check().await, ComponentStatus::Ready);

        accept_task.abort();
    }

    #[tokio::test]
    async fn tcp_connect_check_fails_on_refused_port() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = listener.local_addr().unwrap();
        drop(listener);

        let check =
            TcpConnectHealthCheck::new("tcp_listener", closed_addr).with_cache_ttl(Duration::ZERO);
        assert_eq!(check.check().await, ComponentStatus::Unavailable);
    }

    #[tokio::test]
    async fn tcp_connect_check_handles_timeout_and_clamps_below_default_check_timeout() {
        let slow_dialer: ProbeDialer = Arc::new(|_addr| {
            Box::pin(async {
                tokio::time::sleep(Duration::from_millis(250)).await;
                Ok(())
            })
        });

        // Verifica que timeouts excessivos são limitados abaixo de DEFAULT_CHECK_TIMEOUT.
        let clamped = TcpConnectHealthCheck::new("tcp_listener", "127.0.0.1:9999".parse().unwrap())
            .with_timeout(Duration::from_secs(10));
        assert!(clamped.timeout() < DEFAULT_CHECK_TIMEOUT);
        assert_eq!(clamped.timeout(), MAX_TCP_PROBE_TIMEOUT);

        // Verifica falha fechada quando o socket excede o timeout configurado.
        let check = TcpConnectHealthCheck::new("tcp_listener", "127.0.0.1:9999".parse().unwrap())
            .with_timeout(Duration::from_millis(40))
            .with_cache_ttl(Duration::ZERO)
            .with_dialer(slow_dialer);
        assert_eq!(check.check().await, ComponentStatus::Unavailable);
    }

    #[tokio::test]
    async fn tcp_connect_check_caches_results_to_prevent_probe_storms() {
        let dial_count = Arc::new(AtomicUsize::new(0));
        let dial_counter = Arc::clone(&dial_count);
        let counting_dialer: ProbeDialer = Arc::new(move |_addr| {
            dial_counter.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        });

        let check = TcpConnectHealthCheck::new("tcp_listener", "127.0.0.1:9998".parse().unwrap())
            .with_cache_ttl(Duration::from_millis(200))
            .with_dialer(counting_dialer);

        for _ in 0..10 {
            assert_eq!(check.check().await, ComponentStatus::Ready);
        }
        assert_eq!(dial_count.load(Ordering::SeqCst), 1);

        tokio::time::sleep(Duration::from_millis(220)).await;
        assert_eq!(check.check().await, ComponentStatus::Ready);
        assert_eq!(dial_count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn bootstrap_enforces_loopback_only_and_tracks_listener_and_heartbeat_lifecycle() {
        // Rejeita bind não loopback.
        let non_loopback: SocketAddr = "0.0.0.0:0".parse().unwrap();
        let err = P2pHealthBootstrap::new("test-p2p")
            .spawn(non_loopback)
            .await
            .err()
            .expect("must reject non-loopback");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

        // Inicia em loopback com heartbeat curto.
        let health = P2pHealthBootstrap::new("test-p2p")
            .with_heartbeat_max_age(Duration::from_millis(80))
            .with_tcp_cache_ttl(Duration::ZERO)
            .with_check(SyncHealthCheck::new("subsystem", || true))
            .spawn("127.0.0.1:0".parse().unwrap())
            .await
            .expect("spawn loopback health server");

        // /healthz responde 200 imediatamente; /readyz responde 503 enquanto listener não vinculado.
        let (status, body) = http_get_json(health.health_addr(), "/healthz").await;
        assert_eq!(status, 200);
        assert_eq!(body["alive"], true);

        let (status, body) = http_get_json(health.health_addr(), "/readyz").await;
        assert_eq!(status, 503);
        assert_eq!(body["ready"], false);
        assert_eq!(body["components"]["tcp_listener"], "unavailable");
        assert_eq!(body["components"]["accept_loop_heartbeat"], "unavailable");

        // Vincula um listener real e registra batimento -> /readyz retorna 200.
        let service_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let service_addr = service_listener.local_addr().unwrap();
        let accept_task =
            tokio::spawn(
                async move { while let Ok((_stream, _)) = service_listener.accept().await {} },
            );

        health.set_listener_addr(service_addr);
        health.beat();

        let (status, body) = http_get_json(health.health_addr(), "/readyz").await;
        assert_eq!(status, 200);
        assert_eq!(body["ready"], true);
        assert_eq!(body["components"]["tcp_listener"], "ready");
        assert_eq!(body["components"]["accept_loop_heartbeat"], "ready");
        assert_eq!(body["components"]["subsystem"], "ready");

        // Aguarda expiração do heartbeat -> /readyz retorna 503.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let (status, body) = http_get_json(health.health_addr(), "/readyz").await;
        assert_eq!(status, 503);
        assert_eq!(body["components"]["accept_loop_heartbeat"], "unavailable");

        // Recupera com novo batimento, depois derruba o listener -> /readyz retorna 503.
        health.beat();
        let (status, _) = http_get_json(health.health_addr(), "/readyz").await;
        assert_eq!(status, 200);

        accept_task.abort();
        let _ = accept_task.await;

        let (status, body) = http_get_json(health.health_addr(), "/readyz").await;
        assert_eq!(status, 503);
        assert_eq!(body["components"]["tcp_listener"], "unavailable");
    }
}
