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

    /// Caminho de arquivo contendo a semente hexadecimal (32 bytes) da chave Ed25519.
    #[arg(long, env = "ARKHE_SAFETY_GATEWAY_SIGNING_KEY_FILE")]
    signing_key_file: Option<PathBuf>,

    /// Endereço loopback opcional (`127.0.0.1:<porta>` ou `[::1]:<porta>`) para `/healthz`, `/readyz` e `/metrics`.
    #[arg(long, env = "ARKHE_SAFETY_GATEWAY_ADMIN_LISTEN")]
    admin_listen: Option<SocketAddr>,

    /// UIDs autorizados a consultar estado e acionar E-stop no socket admin (`SO_PEERCRED`).
    #[arg(long = "allowed-admin-uid", value_delimiter = ',')]
    allowed_admin_uids: Vec<u32>,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let telemetry = match arkhe_telemetry::init("arkhe-safety-gateway", "info").await {
        Ok(guard) => guard,
        Err(err) => {
            eprintln!("arkhe-safety-gateway (fail-closed): falha ao inicializar telemetria: {err}");
            std::process::exit(1);
        }
    };

    let result = run(cli).await;
    arkhe_telemetry::shutdown(telemetry).await;

    if let Err(err) = result {
        eprintln!("arkhe-safety-gateway (fail-closed): {err}");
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
            "chave Ed25519 obrigatória ausente ou inválida (--signing-key-hex / --signing-key-file / ARKHE_SAFETY_GATEWAY_SIGNING_KEY_HEX / ARKHE_SAFETY_GATEWAY_SIGNING_KEY_FILE): {err}"
        )
    })?;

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
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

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
        shutdown_rx,
        read_timeout,
        drain_timeout,
    )
    .await?;

    tracing::info!(
        gateway_socket = %cli.gateway_socket.display(),
        admin_socket = %cli.admin_socket.display(),
        daemon_socket = %cli.daemon_socket.display(),
        "arkhe-safety-gateway iniciado em modo fail-closed"
    );

    arkhe_telemetry::shutdown_signal().await;
    tracing::info!("sinal de encerramento recebido; drenando conexões IPC do gateway");
    ready.store(false, Ordering::SeqCst);
    let _ = shutdown_tx.send(true);

    let _ = jules_handle.await;
    let _ = admin_handle.await;
    if let Some(handle) = admin_server {
        let _ = tokio::time::timeout(drain_timeout, handle).await;
    }
    let _ = std::fs::remove_file(&cli.gateway_socket);
    let _ = std::fs::remove_file(&cli.admin_socket);
    Ok(())
}
