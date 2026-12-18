//! Binário `arkhe-safety-gateway` — gateway federado de E-stop e relayer on-chain.

use arkhe_health::{
    axum::spawn_loopback_admin_server, AsyncHealthCheck, ComponentStatus, HealthRegistry,
    SyncHealthCheck, DEFAULT_CHECK_TIMEOUT,
};
use arkhe_safety_gateway::{
    admin_socket::{
        serve_admin_socket, AdminEndpoint, DEFAULT_ADMIN_DRAIN_TIMEOUT, DEFAULT_ADMIN_READ_TIMEOUT,
    },
    daemon_client::SafetyDaemonClient,
    jules_bridge::{serve_jules_bridge, JulesBridge, DEFAULT_DRAIN_TIMEOUT},
    jules_wire::ContentHash,
};
use arkhe_safety_transport::load_required_signing_key;
use clap::Parser;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

#[derive(Debug, Parser)]
#[command(
    name = "arkhe-safety-gateway",
    about = "Gateway federado de E-stop entre arkhe-safety-daemon, arkhe-jules e arkhe"
)]
struct Cli {
    /// Caminho do socket Unix do daemon canônico `arkhe-safety-daemon`.
    #[arg(long, env = "ARKHE_SAFETY_DAEMON_SOCKET")]
    daemon_socket: PathBuf,

    /// Caminho do socket Unix exposto para `arkhe-jules-daemon` (framing de 4 bytes).
    #[arg(
        long,
        env = "ARKHE_SAFETY_GATEWAY_SOCKET",
        default_value = "/run/arkhe/safety-gateway.sock"
    )]
    gateway_socket: PathBuf,

    /// Caminho do socket Unix do `arkhe-jules-safety-sidecar`.
    #[arg(
        long,
        env = "ARKHE_JULES_SIDECAR_SOCKET",
        default_value = "/run/arkhe/jules-safety-sidecar.sock"
    )]
    sidecar_socket: PathBuf,

    /// Caminho do socket Unix autenticado (`SO_PEERCRED`) para `arkhe/lib/kernel_isolation_engine.py`.
    #[arg(
        long,
        env = "ARKHE_SAFETY_GATEWAY_ADMIN_SOCKET",
        default_value = "/run/arkhe/safety-gateway-admin.sock"
    )]
    admin_socket: PathBuf,

    /// Timeout de IPC em milissegundos para `arkhe-safety-daemon`.
    #[arg(long, env = "ARKHE_SAFETY_DAEMON_TIMEOUT_MS", default_value_t = 500)]
    daemon_timeout_ms: u64,

    /// Timeout de IPC em milissegundos para `arkhe-jules-safety-sidecar`.
    #[arg(long, env = "ARKHE_JULES_SIDECAR_TIMEOUT_MS", default_value_t = 2000)]
    sidecar_timeout_ms: u64,

    /// Timeout de leitura/ociosidade em milissegundos no socket admin.
    #[arg(
        long,
        env = "ARKHE_SAFETY_GATEWAY_ADMIN_READ_TIMEOUT_MS",
        default_value_t = DEFAULT_ADMIN_READ_TIMEOUT.as_millis() as u64
    )]
    admin_read_timeout_ms: u64,

    /// Timeout de drenagem graciosa em milissegundos ao receber SIGTERM/SIGINT.
    #[arg(
        long,
        env = "ARKHE_SAFETY_GATEWAY_DRAIN_TIMEOUT_MS",
        default_value_t = DEFAULT_DRAIN_TIMEOUT.as_millis() as u64
    )]
    drain_timeout_ms: u64,

    /// Identificador da chave Ed25519 usada pelo gateway para assinar `SafetyRejectionReceipt`.
    #[arg(
        long,
        env = "ARKHE_SAFETY_GATEWAY_KEY_ID",
        default_value = "arkhe-safety-gateway-1"
    )]
    signer_key_id: String,

    /// Semente hexadecimal (32 bytes / 64 hex) da chave Ed25519 de assinatura de rejeição.
    #[arg(long, env = "ARKHE_SAFETY_GATEWAY_SIGNING_KEY_HEX")]
    signing_key_hex: Option<String>,

    /// Caminho opcional de arquivo contendo a semente hexadecimal (32 bytes) da chave Ed25519.
    #[arg(long, env = "ARKHE_SAFETY_GATEWAY_SIGNING_KEY_FILE")]
    signing_key_file: Option<PathBuf>,

    /// Endereço loopback opcional (`127.0.0.1:<porta>` ou `[::1]:<porta>`) para `/healthz`, `/readyz` e `/metrics`.
    #[arg(long, env = "ARKHE_SAFETY_GATEWAY_ADMIN_LISTEN")]
    admin_listen: Option<SocketAddr>,

    /// UIDs autorizados a consultar estado e acionar E-stop no socket admin (`SO_PEERCRED`).
    #[arg(long = "allowed-admin-uid", value_delimiter = ',')]
    allowed_admin_uids: Vec<u32>,

    /// Caminho opcional do arquivo de heartbeat atualizado periodicamente para o `arkhe-health-agent`.
    #[arg(long, env = "ARKHE_SAFETY_GATEWAY_HEARTBEAT_FILE")]
    heartbeat_file: Option<PathBuf>,

    /// Endereço loopback opcional (ex.: `127.0.0.1:9102`) para expor `/metrics` síncrono sem `axum`.
    #[arg(long, env = "ARKHE_SAFETY_GATEWAY_METRICS_ADDR")]
    metrics_addr: Option<String>,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let telemetry =
        match arkhe_telemetry::init("arkhe-safety-gateway", "info,arkhe_safety_gateway=info").await
        {
            Ok(guard) => guard,
            Err(err) => {
                eprintln!(
                    "arkhe-safety-gateway (fail-closed): falha ao inicializar telemetria: {err}"
                );
                std::process::exit(1);
            }
        };

    let result = run(cli).await;
    if let Err(err) = &result {
        tracing::error!(
            service = "arkhe-safety-gateway",
            error = %err,
            "arkhe-safety-gateway encerrou com erro (fail-closed)"
        );
        eprintln!("arkhe-safety-gateway (fail-closed): {err}");
    }
    arkhe_telemetry::shutdown(telemetry).await;
    if result.is_err() {
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<(), String> {
    let signing_key = load_required_signing_key(
        cli.signing_key_hex.as_deref(),
        cli.signing_key_file.as_deref(),
        "ARKHE_SAFETY_GATEWAY_SIGNING_KEY_HEX",
        "ARKHE_SAFETY_GATEWAY_SIGNING_KEY_FILE",
    )
    .map_err(|err| {
        format!(
            "FAIL_CLOSED: chave Ed25519 obrigatória ausente ou inválida (--signing-key-hex / --signing-key-file / ARKHE_SAFETY_GATEWAY_SIGNING_KEY_HEX / ARKHE_SAFETY_GATEWAY_SIGNING_KEY_FILE): {err}"
        )
    })?;

    let metrics_handle = if let Some(ref addr) = cli.metrics_addr {
        Some(
            arkhe_observability::spawn_loopback_sync_metrics_server(addr, "arkhe-safety-gateway")
                .map_err(|e| format!("falha ao iniciar servidor /metrics em {addr}: {e}"))?,
        )
    } else {
        None
    };
    let daemon = SafetyDaemonClient::new(
        &cli.daemon_socket,
        Duration::from_millis(cli.daemon_timeout_ms),
    );

    let bridge = Arc::new(JulesBridge::new(
        daemon.clone(),
        &cli.sidecar_socket,
        Duration::from_millis(cli.sidecar_timeout_ms),
        signing_key,
        cli.signer_key_id,
        ContentHash::ZERO,
    ));

    let allowed_uids = if cli.allowed_admin_uids.is_empty() {
        vec![unsafe { libc::geteuid() }]
    } else {
        cli.allowed_admin_uids
    };
    let admin = Arc::new(AdminEndpoint::new(daemon.clone(), allowed_uids));

    let read_timeout = Duration::from_millis(cli.admin_read_timeout_ms.max(50));
    let drain_timeout = Duration::from_millis(
        cli.drain_timeout_ms
            .max(DEFAULT_ADMIN_DRAIN_TIMEOUT.as_millis().min(100) as u64),
    );
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let ready = Arc::new(AtomicBool::new(false));
    let admin_server = if let Some(bind_addr) = cli.admin_listen {
        let registry = Arc::new(build_gateway_health_registry(
            Arc::clone(&ready),
            daemon.clone(),
            cli.sidecar_socket.clone(),
        ));
        let (local_addr, handle) =
            spawn_loopback_admin_server(bind_addr, registry, shutdown_rx.clone())
                .await
                .map_err(|e| format!("falha ao iniciar servidor administrativo HTTP: {e}"))?;
        tracing::info!(admin_listen = %local_addr, "listener administrativo loopback iniciado");
        Some(handle)
    } else {
        None
    };

    let jules_handle = serve_jules_bridge(
        &cli.gateway_socket,
        bridge,
        shutdown_rx.clone(),
        drain_timeout,
    )
    .await?;
    let admin_handle = serve_admin_socket(
        &cli.admin_socket,
        admin,
        shutdown_rx.clone(),
        read_timeout,
        drain_timeout,
    )
    .await?;
    ready.store(true, Ordering::SeqCst);

    let heartbeat_handle = cli.heartbeat_file.clone().map(|hb_path| {
        let mut hb_shutdown = shutdown_rx.clone();
        let _ = arkhe_observability::touch_heartbeat_file(&hb_path);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            loop {
                tokio::select! {
                    _ = hb_shutdown.changed() => {
                        if *hb_shutdown.borrow() {
                            break;
                        }
                    }
                    _ = interval.tick() => {
                        let _ = arkhe_observability::touch_heartbeat_file(&hb_path);
                    }
                }
            }
        })
    });

    tracing::info!(
        gateway_socket = %cli.gateway_socket.display(),
        admin_socket = %cli.admin_socket.display(),
        daemon_socket = %cli.daemon_socket.display(),
        metrics_addr = ?metrics_handle.as_ref().map(|h| h.local_addr().to_string()),
        "arkhe-safety-gateway iniciado em modo fail-closed"
    );

    arkhe_telemetry::shutdown_signal().await;
    tracing::info!("sinal de encerramento recebido; drenando conexões IPC do gateway");
    ready.store(false, Ordering::SeqCst);
    let _ = shutdown_tx.send(true);

    let _ = jules_handle.await;
    let _ = admin_handle.await;
    if let Some(handle) = heartbeat_handle {
        let _ = handle.await;
    }
    if let Some(handle) = admin_server {
        let _ = tokio::time::timeout(drain_timeout, handle).await;
    }
    if let Some(handle) = metrics_handle {
        handle.shutdown();
    }
    let _ = std::fs::remove_file(&cli.gateway_socket);
    let _ = std::fs::remove_file(&cli.admin_socket);
    Ok(())
}

/// Constrói o registro de prontidão do gateway verificando o bind dos sockets locais
/// e a acessibilidade ao vivo do `arkhe-safety-daemon` e do `sidecar_socket`.
fn build_gateway_health_registry(
    ready: Arc<AtomicBool>,
    daemon: SafetyDaemonClient,
    sidecar_socket: PathBuf,
) -> HealthRegistry {
    let ready_flag = Arc::clone(&ready);
    HealthRegistry::new("arkhe-safety-gateway")
        .with_check(SyncHealthCheck::new("gateway_sockets", move || {
            ready_flag.load(Ordering::SeqCst)
        }))
        .with_check(AsyncHealthCheck::new("safety_daemon", move || {
            let daemon = daemon.clone();
            async move {
                match tokio::time::timeout(DEFAULT_CHECK_TIMEOUT, daemon.query_status()).await {
                    Ok(Ok(status)) if status.ok => ComponentStatus::Ready,
                    _ => ComponentStatus::Unavailable,
                }
            }
        }))
        .with_check(AsyncHealthCheck::new("sidecar_socket", move || {
            let sidecar_socket = sidecar_socket.clone();
            async move {
                match tokio::time::timeout(
                    DEFAULT_CHECK_TIMEOUT,
                    tokio::net::UnixStream::connect(&sidecar_socket),
                )
                .await
                {
                    Ok(Ok(_)) => ComponentStatus::Ready,
                    _ => ComponentStatus::Unavailable,
                }
            }
        }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_safety_daemon::{
        active_stop::ActiveStopConfig,
        ipc::{serve_unix_socket, SafetyPlaneConfig, SafetyPlaneEngine},
        watchdog::{MockMonotonicClock, WatchdogThresholds},
    };
    use ed25519_dalek::SigningKey;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    async fn http_get(addr: SocketAddr, path: &str) -> (u16, String) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.unwrap();
        let status = raw
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let body = raw
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_string())
            .unwrap_or_default();
        (status, body)
    }

    #[tokio::test]
    async fn safety_gateway_readyz_requires_bound_sockets_and_daemon_probe() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "arkhe-gateway-readyz-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let daemon_socket = dir.join("safety-daemon.sock");
        let sidecar_socket = dir.join("sidecar.sock");
        let gateway_socket = dir.join("gateway.sock");
        let admin_socket = dir.join("gateway-admin.sock");

        let uid = unsafe { libc::geteuid() };
        let receipt_key = SigningKey::from_bytes(&[0x45u8; 32]);
        let clock = Arc::new(MockMonotonicClock::new(1_000_000_000));
        let (daemon_journal, _daemon_writer) =
            arkhe_safety_daemon::audit::AuditJournalHandle::spawn(
                dir.join("gateway-audit.ndjson"),
                receipt_key.clone(),
                arkhe_safety_daemon::audit::DEFAULT_AUDIT_QUEUE_CAPACITY,
            )
            .unwrap();
        let engine = Arc::new(
            SafetyPlaneEngine::new(
                SafetyPlaneConfig {
                    arkhe_uids: vec![uid],
                    operator_uids: vec![uid.saturating_add(1)],
                    limits: std::collections::HashMap::new(),
                    initial_joints: vec![],
                    verifying_key: None,
                    watchdog_thresholds: WatchdogThresholds::default(),
                    active_stop_config: ActiveStopConfig::default(),
                    pinned_cpu: None,
                    capabilities: vec![],
                },
                clock,
                receipt_key,
                daemon_journal,
            )
            .unwrap(),
        );
        let daemon_server = serve_unix_socket(&daemon_socket, engine).await.unwrap();
        let sidecar_listener = UnixListener::bind(&sidecar_socket).unwrap();

        let daemon = SafetyDaemonClient::new(&daemon_socket, Duration::from_millis(500));
        let bridge = Arc::new(JulesBridge::new(
            daemon.clone(),
            &sidecar_socket,
            Duration::from_millis(500),
            SigningKey::from_bytes(&[0x44u8; 32]),
            "gateway-test-key",
            ContentHash::ZERO,
        ));
        let admin = Arc::new(AdminEndpoint::new(daemon.clone(), vec![uid]));

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let ready = Arc::new(AtomicBool::new(false));
        let registry = Arc::new(build_gateway_health_registry(
            Arc::clone(&ready),
            daemon,
            sidecar_socket.clone(),
        ));
        let (addr, admin_http_handle) = spawn_loopback_admin_server(
            "127.0.0.1:0".parse().unwrap(),
            registry,
            shutdown_rx.clone(),
        )
        .await
        .unwrap();

        // 1. Antes de vincular os sockets do gateway, /readyz deve retornar HTTP 503.
        let (pre_bind_status, pre_bind_body) = http_get(addr, "/readyz").await;
        assert_eq!(pre_bind_status, 503);
        let pre_bind_json: serde_json::Value = serde_json::from_str(&pre_bind_body).unwrap();
        assert_eq!(pre_bind_json["ready"], false);
        assert_eq!(
            pre_bind_json["components"]["gateway_sockets"],
            "unavailable"
        );
        assert_eq!(pre_bind_json["components"]["safety_daemon"], "ready");
        assert_eq!(pre_bind_json["components"]["sidecar_socket"], "ready");

        // 2. Após vincular ambos os sockets do gateway, /readyz deve retornar HTTP 200.
        let jules_handle = serve_jules_bridge(
            &gateway_socket,
            bridge,
            shutdown_rx.clone(),
            Duration::from_millis(200),
        )
        .await
        .unwrap();
        let admin_sock_handle = serve_admin_socket(
            &admin_socket,
            admin,
            shutdown_rx.clone(),
            Duration::from_millis(200),
            Duration::from_millis(200),
        )
        .await
        .unwrap();
        ready.store(true, Ordering::SeqCst);

        let (ready_status, ready_body) = http_get(addr, "/readyz").await;
        assert_eq!(ready_status, 200);
        let ready_json: serde_json::Value = serde_json::from_str(&ready_body).unwrap();
        assert_eq!(ready_json["ready"], true);
        assert_eq!(ready_json["components"]["gateway_sockets"], "ready");
        assert_eq!(ready_json["components"]["safety_daemon"], "ready");
        assert_eq!(ready_json["components"]["sidecar_socket"], "ready");

        // 3. Quando o arkhe-safety-daemon fica inacessível, /readyz deve retornar HTTP 503
        //    sem vazar caminhos de socket ou mensagens de erro internas.
        daemon_server.abort();
        let _ = std::fs::remove_file(&daemon_socket);
        let (degraded_status, degraded_body) = http_get(addr, "/readyz").await;
        assert_eq!(degraded_status, 503);
        let degraded_json: serde_json::Value = serde_json::from_str(&degraded_body).unwrap();
        assert_eq!(degraded_json["ready"], false);
        assert_eq!(degraded_json["components"]["safety_daemon"], "unavailable");
        assert!(
            !degraded_body.contains("safety-daemon.sock"),
            "resposta /readyz não deve vazar caminhos internos: {degraded_body}"
        );

        drop(sidecar_listener);
        ready.store(false, Ordering::SeqCst);
        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), jules_handle).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), admin_sock_handle).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), admin_http_handle).await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
