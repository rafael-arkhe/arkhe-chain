//! Binário `arkhe-safety-gateway` — gateway federado de E-stop e relayer on-chain.

use arkhe_health::{axum::spawn_loopback_admin_server, HealthRegistry, SyncHealthCheck};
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
    let admin = Arc::new(AdminEndpoint::new(daemon, allowed_uids));

    let read_timeout = Duration::from_millis(cli.admin_read_timeout_ms.max(50));
    let drain_timeout = Duration::from_millis(
        cli.drain_timeout_ms
            .max(DEFAULT_ADMIN_DRAIN_TIMEOUT.as_millis().min(100) as u64),
    );
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let ready = Arc::new(AtomicBool::new(true));
    let ready_flag = Arc::clone(&ready);
    let admin_server = if let Some(bind_addr) = cli.admin_listen {
        let registry = Arc::new(HealthRegistry::new("arkhe-safety-gateway").with_check(
            SyncHealthCheck::new("gateway_sockets", move || ready_flag.load(Ordering::SeqCst)),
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
