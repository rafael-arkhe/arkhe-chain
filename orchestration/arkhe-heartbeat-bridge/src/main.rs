use arkhe_health::{axum::spawn_loopback_admin_server, HealthRegistry, SyncHealthCheck};
use arkhe_heartbeat_bridge::{
    run_bridge_loop, CosmWasmRpcXClockSource, EvmRpcSafetyPlaneSink, HeartbeatBridge,
};
use arkhe_safety_protocol::DEFAULT_SAFETY_DAEMON_SOCKET;
use clap::Parser;
use ed25519_dalek::SigningKey;
use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::sync::watch;

#[derive(Debug, Parser)]
#[command(
    name = "arkhe-heartbeat-bridge",
    about = "Ponte isolada de heartbeat entre xclock-heartbeat-supervisor, SafetyPlane.sol e arkhe-safety-daemon"
)]
struct Args {
    /// Caminho do socket Unix do daemon canônico arkhe-safety-daemon.
    #[arg(long, default_value = DEFAULT_SAFETY_DAEMON_SOCKET)]
    daemon_socket: PathBuf,

    /// URL LCD/REST da chain Juno que hospeda xclock-heartbeat-supervisor.
    #[arg(long)]
    juno_lcd_url: String,

    /// Endereço do contrato CosmWasm xclock-heartbeat-supervisor.
    #[arg(long)]
    xclock_contract: String,

    /// URL JSON-RPC EVM onde SafetyPlane.sol está implantado.
    #[arg(long)]
    evm_rpc_url: String,

    /// Endereço do contrato Solidity SafetyPlane.sol.
    #[arg(long)]
    safety_plane_contract: String,

    /// Endereço EVM autorizado como heartbeatRelayer em SafetyPlane.sol.
    #[arg(long)]
    relayer_address: String,

    /// Identificador lógico do relayer nas atualizações assinadas.
    #[arg(long, default_value = "arkhe-heartbeat-bridge")]
    relayer_id: String,

    /// Chave privada Ed25519 (32 bytes hex) para assinar atualizações de TTL.
    #[arg(long)]
    signing_key_hex: Option<String>,

    /// TTL de heartbeat em milissegundos anunciado ao arkhe-safety-daemon.
    #[arg(long, default_value_t = 15_000)]
    ttl_ms: u64,

    /// Intervalo de sondagem em milissegundos.
    #[arg(long, default_value_t = 1_000)]
    poll_interval_ms: u64,

    /// Endereço loopback opcional (`127.0.0.1:<porta>` ou `[::1]:<porta>`) para `/healthz`, `/readyz` e `/metrics` (ou env `ARKHE_HEARTBEAT_BRIDGE_ADMIN_LISTEN`).
    #[arg(long)]
    admin_listen: Option<SocketAddr>,

    /// Caminho opcional do arquivo de heartbeat atualizado a cada ciclo saudável para o arkhe-health-agent.
    #[arg(long)]
    heartbeat_file: Option<PathBuf>,

    /// Endereço loopback opcional (ex.: `127.0.0.1:9103`) para expor `/metrics` síncrono sem `axum`.
    #[arg(long)]
    metrics_addr: Option<String>,
}

fn load_signing_key(hex_arg: Option<&String>) -> Result<SigningKey, String> {
    let raw = match hex_arg {
        Some(v) => v.clone(),
        None => std::env::var("ARKHE_HEARTBEAT_BRIDGE_SIGNING_KEY_HEX").map_err(|_| {
            "chave Ed25519 obrigatória (--signing-key-hex ou ARKHE_HEARTBEAT_BRIDGE_SIGNING_KEY_HEX)"
                .to_string()
        })?,
    };
    let bytes = hex::decode(raw.trim()).map_err(|e| format!("signing key hex inválido: {e}"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "signing key deve ter exatamente 32 bytes".to_string())?;
    Ok(SigningKey::from_bytes(&arr))
}

fn resolve_optional_socket_addr(
    arg: Option<SocketAddr>,
    env_var: &str,
) -> Result<Option<SocketAddr>, String> {
    if let Some(addr) = arg {
        return Ok(Some(addr));
    }
    if let Ok(raw) = std::env::var(env_var) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let parsed = trimmed
                .parse::<SocketAddr>()
                .map_err(|e| format!("endereço inválido em {env_var}: {e}"))?;
            return Ok(Some(parsed));
        }
    }
    Ok(None)
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let telemetry =
        match arkhe_telemetry::init("arkhe-heartbeat-bridge", "info,arkhe_heartbeat_bridge=info")
            .await
        {
            Ok(guard) => guard,
            Err(err) => {
                eprintln!(
                    "arkhe-heartbeat-bridge (fail-closed): falha ao inicializar telemetria: {err}"
                );
                std::process::exit(1);
            }
        };

    let result = run(args).await;
    if let Err(err) = &result {
        tracing::error!(
            service = "arkhe-heartbeat-bridge",
            error = %err,
            "arkhe-heartbeat-bridge encerrou com erro"
        );
        eprintln!("arkhe-heartbeat-bridge (fail-closed): {err}");
    }
    arkhe_telemetry::shutdown(telemetry).await;
    if result.is_err() {
        std::process::exit(1);
    }
}

async fn run(args: Args) -> Result<(), String> {
    let signing_key = load_signing_key(args.signing_key_hex.as_ref())?;
    let admin_listen =
        resolve_optional_socket_addr(args.admin_listen, "ARKHE_HEARTBEAT_BRIDGE_ADMIN_LISTEN")?;
    let metrics_handle = if let Some(ref addr) = args.metrics_addr {
        Some(
            arkhe_observability::spawn_loopback_sync_metrics_server(addr, "arkhe-heartbeat-bridge")
                .map_err(|e| format!("falha ao iniciar servidor /metrics em {addr}: {e}"))?,
        )
    } else {
        None
    };
    let xclock = Arc::new(
        CosmWasmRpcXClockSource::new(args.juno_lcd_url, args.xclock_contract)
            .map_err(|e| format!("falha ao inicializar cliente LCD x/clock: {e}"))?,
    );
    let contract = Arc::new(
        EvmRpcSafetyPlaneSink::new(
            args.evm_rpc_url,
            args.safety_plane_contract,
            args.relayer_address,
        )
        .map_err(|e| format!("falha ao inicializar cliente RPC SafetyPlane: {e}"))?,
    );
    let bridge = HeartbeatBridge::new(
        args.relayer_id,
        signing_key,
        args.daemon_socket,
        args.ttl_ms,
        xclock,
        contract,
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let ready = Arc::new(AtomicBool::new(false));
    let ready_flag = Arc::clone(&ready);
    let admin_server = if let Some(bind_addr) = admin_listen {
        let registry = Arc::new(HealthRegistry::new("arkhe-heartbeat-bridge").with_check(
            SyncHealthCheck::new("heartbeat_relay", move || ready_flag.load(Ordering::SeqCst)),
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

    let signal_tx = shutdown_tx.clone();
    let signal_task = tokio::spawn(async move {
        arkhe_telemetry::shutdown_signal().await;
        tracing::info!("encerrando arkhe-heartbeat-bridge");
        let _ = signal_tx.send(true);
    });

    run_bridge_loop(
        &bridge,
        Duration::from_millis(args.poll_interval_ms.max(50)),
        args.heartbeat_file.as_deref(),
        Arc::clone(&ready),
        shutdown_rx,
    )
    .await;

    ready.store(false, Ordering::SeqCst);
    let _ = shutdown_tx.send(true);
    signal_task.abort();
    if let Some(handle) = admin_server {
        let _ = tokio::time::timeout(Duration::from_secs(5), handle).await;
    }
    if let Some(handle) = metrics_handle {
        handle.shutdown();
    }
    Ok(())
}
