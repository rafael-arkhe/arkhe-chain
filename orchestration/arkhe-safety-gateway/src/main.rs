//! Binário `arkhe-safety-gateway` — gateway federado de E-stop e relayer on-chain.

use arkhe_safety_gateway::{
    admin_socket::{serve_admin_socket, AdminEndpoint},
    daemon_client::SafetyDaemonClient,
    jules_bridge::{serve_jules_bridge, JulesBridge},
    jules_wire::ContentHash,
};
use clap::Parser;
use ed25519_dalek::SigningKey;
use std::path::PathBuf;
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

    /// UIDs autorizados a consultar estado e acionar E-stop no socket admin (`SO_PEERCRED`).
    #[arg(long = "allowed-admin-uid", value_delimiter = ',')]
    allowed_admin_uids: Vec<u32>,
}

fn load_signing_key(hex_opt: Option<&str>) -> Result<SigningKey, String> {
    if let Some(raw) = hex_opt {
        let bytes =
            hex::decode(raw.trim()).map_err(|e| format!("signing_key_hex inválido: {e}"))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "signing_key_hex deve conter exatamente 32 bytes".to_string())?;
        Ok(SigningKey::from_bytes(&arr))
    } else {
        let mut seed = [0u8; 32];
        let hash = blake3::hash(format!("arkhe-safety-gateway-{}", std::process::id()).as_bytes());
        seed.copy_from_slice(hash.as_bytes());
        Ok(SigningKey::from_bytes(&seed))
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();
    let cli = Cli::parse();

    let signing_key = load_signing_key(cli.signing_key_hex.as_deref())?;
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

    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let jules_handle = serve_jules_bridge(
        &cli.gateway_socket,
        bridge,
        shutdown_rx.clone(),
        arkhe_safety_gateway::jules_bridge::DEFAULT_DRAIN_TIMEOUT,
    )
    .await?;
    let admin_handle = serve_admin_socket(
        &cli.admin_socket,
        admin,
        shutdown_rx,
        arkhe_safety_gateway::admin_socket::DEFAULT_ADMIN_READ_TIMEOUT,
        arkhe_safety_gateway::admin_socket::DEFAULT_ADMIN_DRAIN_TIMEOUT,
    )
    .await?;

    tracing::info!(
        gateway_socket = %cli.gateway_socket.display(),
        admin_socket = %cli.admin_socket.display(),
        daemon_socket = %cli.daemon_socket.display(),
        "arkhe-safety-gateway iniciado em modo fail-closed"
    );

    tokio::signal::ctrl_c().await?;
    jules_handle.abort();
    admin_handle.abort();
    let _ = std::fs::remove_file(&cli.gateway_socket);
    let _ = std::fs::remove_file(&cli.admin_socket);
    Ok(())
}
