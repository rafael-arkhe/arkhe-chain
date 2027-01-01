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
    relayer::{
        CosmWasmXClockObserver, EvmJsonRpcSafetyPlaneClient, GatewayQuarantineRelayService,
        HeartbeatRelayer, QuarantineMeshConfig, QuarantineMeshEnvArgs, RelayerConfig,
        SafetyPlaneEvmClient, UnconfiguredSafetyPlaneClient, UnconfiguredXClockObserver,
        XClockObserver, DEFAULT_MAX_CONCURRENT_PEERS,
    },
};
use arkhe_safety_transport::{load_required_signing_key, DEFAULT_UDS_MAX_CONCURRENT_CLIENTS};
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

    /// Lista de peers L10 da malha de quarentena (`hub_id|region_id|url|server_domain|pubkey_hex,...`).
    #[arg(long, env = "ARKHE_QUARANTINE_MESH_PEERS")]
    quarantine_mesh_peers: Option<String>,

    /// Identificador do hub emissor de `NetworkQuarantineOrder`.
    #[arg(long, env = "ARKHE_QUARANTINE_ISSUER_HUB_ID")]
    quarantine_issuer_hub_id: Option<String>,

    /// Região do gateway na malha federada L10.
    #[arg(long, env = "ARKHE_QUARANTINE_REGION_ID")]
    quarantine_region_id: Option<String>,

    /// Chaves públicas Ed25519 (hex separadas por vírgula) autorizadas a assinar `CoherenceReport`.
    #[arg(long, env = "ARKHE_QUARANTINE_TRUSTED_COHERENCE_KEYS_HEX")]
    quarantine_trusted_coherence_keys: Option<String>,

    /// Certificado CA PEM para mTLS da malha de quarentena.
    #[arg(long, env = "ARKHE_QUARANTINE_MTLS_CA_CERT")]
    quarantine_mtls_ca_cert: Option<PathBuf>,

    /// Certificado folha PEM do gateway para mTLS da malha de quarentena.
    #[arg(long, env = "ARKHE_QUARANTINE_MTLS_CERT")]
    quarantine_mtls_cert: Option<PathBuf>,

    /// Chave privada PEM do gateway para mTLS da malha de quarentena.
    #[arg(long, env = "ARKHE_QUARANTINE_MTLS_KEY")]
    quarantine_mtls_key: Option<PathBuf>,

    /// TTL em segundos para ordens `NetworkQuarantineOrder` emitidas pelo gateway.
    #[arg(long, env = "ARKHE_QUARANTINE_TTL_SECS", default_value_t = 3600)]
    quarantine_ttl_secs: i64,

    /// Timeout RPC em milissegundos para chamadas gRPC mTLS de quarentena.
    #[arg(long, env = "ARKHE_QUARANTINE_RPC_TIMEOUT_MS", default_value_t = 5000)]
    quarantine_rpc_timeout_ms: u64,

    /// Limite máximo de peers consultados concorrentemente durante broadcast de quarentena.
    #[arg(
        long,
        env = "ARKHE_QUARANTINE_MAX_CONCURRENT_PEERS",
        default_value_t = DEFAULT_MAX_CONCURRENT_PEERS
    )]
    quarantine_max_concurrent_peers: usize,

    /// Endereço opcional de escuta gRPC mTLS do gateway para receber `CoherenceReport` e encaminhar via malha.
    #[arg(long, env = "ARKHE_QUARANTINE_LISTEN")]
    quarantine_listen: Option<SocketAddr>,

    /// Identidades X.509 autorizadas a enviar `CoherenceReport` ao listener gRPC de quarentena.
    #[arg(
        long = "quarantine-allowed-peer",
        env = "ARKHE_QUARANTINE_ALLOWED_PEERS",
        value_delimiter = ','
    )]
    quarantine_allowed_peers: Vec<String>,

    /// URL LCD opcional do supervisor CosmWasm x/clock v2 para ativar o loop on-chain do relayer.
    #[arg(long, env = "ARKHE_XCLOCK_LCD_URL")]
    xclock_lcd_url: Option<String>,

    /// Endereço do contrato CosmWasm x/clock v2.
    #[arg(long, env = "ARKHE_XCLOCK_CONTRACT")]
    xclock_contract: Option<String>,

    /// URL JSON-RPC opcional do SafetyPlane.sol para o loop on-chain do relayer.
    #[arg(long, env = "ARKHE_SAFETY_PLANE_RPC_URL")]
    safety_plane_rpc_url: Option<String>,

    /// Endereço do contrato EVM SafetyPlane.sol.
    #[arg(long, env = "ARKHE_SAFETY_PLANE_CONTRACT")]
    safety_plane_contract: Option<String>,

    /// Endereço remetente (from) do relayer para `recordHeartbeat`.
    #[arg(long, env = "ARKHE_SAFETY_PLANE_RELAYER_FROM")]
    safety_plane_from: Option<String>,

    /// TTL do heartbeat em segundos para o relayer on-chain.
    #[arg(long, env = "ARKHE_RELAYER_HEARTBEAT_TTL_SECS", default_value_t = 30)]
    relayer_heartbeat_ttl_secs: u64,

    /// Intervalo de polling em milissegundos para o relayer on-chain.
    #[arg(long, env = "ARKHE_RELAYER_POLL_INTERVAL_MS", default_value_t = 5000)]
    relayer_poll_interval_ms: u64,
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
        signing_key.clone(),
        cli.signer_key_id,
        ContentHash::ZERO,
    ));

    let quarantine_mesh = QuarantineMeshConfig::from_args(
        &QuarantineMeshEnvArgs {
            issuer_hub_id: cli.quarantine_issuer_hub_id.clone(),
            region_id: cli.quarantine_region_id.clone(),
            peers_raw: cli.quarantine_mesh_peers.clone(),
            trusted_coherence_keys_hex: cli.quarantine_trusted_coherence_keys.clone(),
            mtls_ca_cert_path: cli.quarantine_mtls_ca_cert.clone(),
            mtls_cert_path: cli.quarantine_mtls_cert.clone(),
            mtls_key_path: cli.quarantine_mtls_key.clone(),
            quarantine_ttl_secs: Some(cli.quarantine_ttl_secs),
            rpc_timeout_ms: Some(cli.quarantine_rpc_timeout_ms),
            max_concurrent_peers: Some(cli.quarantine_max_concurrent_peers),
        },
        signing_key.clone(),
    )?;

    let has_onchain_relayer = cli.xclock_lcd_url.is_some()
        || cli.xclock_contract.is_some()
        || cli.safety_plane_rpc_url.is_some()
        || cli.safety_plane_contract.is_some();

    let (supervisor, onchain): (Arc<dyn XClockObserver>, Arc<dyn SafetyPlaneEvmClient>) =
        if has_onchain_relayer {
            let lcd = cli.xclock_lcd_url.clone().ok_or_else(|| {
                "FAIL_CLOSED: ARKHE_XCLOCK_LCD_URL is required when on-chain relayer is enabled"
                    .to_string()
            })?;
            let xclock_addr = cli.xclock_contract.clone().ok_or_else(|| {
                "FAIL_CLOSED: ARKHE_XCLOCK_CONTRACT is required when on-chain relayer is enabled"
                    .to_string()
            })?;
            let rpc = cli.safety_plane_rpc_url.clone().ok_or_else(|| {
                "FAIL_CLOSED: ARKHE_SAFETY_PLANE_RPC_URL is required when on-chain relayer is enabled".to_string()
            })?;
            let sp_addr = cli.safety_plane_contract.clone().ok_or_else(|| {
                "FAIL_CLOSED: ARKHE_SAFETY_PLANE_CONTRACT is required when on-chain relayer is enabled".to_string()
            })?;
            let from = cli
                .safety_plane_from
                .clone()
                .unwrap_or_else(|| "0x0000000000000000000000000000000000000000".into());
            (
                Arc::new(
                    CosmWasmXClockObserver::new(lcd, xclock_addr)
                        .map_err(|e| format!("FAIL_CLOSED: {e}"))?,
                ),
                Arc::new(
                    EvmJsonRpcSafetyPlaneClient::new(rpc, sp_addr, from)
                        .map_err(|e| format!("FAIL_CLOSED: {e}"))?,
                ),
            )
        } else {
            (
                Arc::new(UnconfiguredXClockObserver),
                Arc::new(UnconfiguredSafetyPlaneClient),
            )
        };

    let ready = Arc::new(AtomicBool::new(false));

    let relayer = if let Some(ref mesh_cfg) = quarantine_mesh {
        Some(Arc::new(
            HeartbeatRelayer::new(
                supervisor,
                onchain,
                daemon.clone(),
                RelayerConfig {
                    heartbeat_ttl_secs: cli.relayer_heartbeat_ttl_secs,
                    poll_interval: Duration::from_millis(cli.relayer_poll_interval_ms.max(100)),
                },
            )
            .with_quarantine_mesh(mesh_cfg.clone())
            .with_readiness_flag(Arc::clone(&ready)),
        ))
    } else if has_onchain_relayer {
        Some(Arc::new(
            HeartbeatRelayer::new(
                supervisor,
                onchain,
                daemon.clone(),
                RelayerConfig {
                    heartbeat_ttl_secs: cli.relayer_heartbeat_ttl_secs,
                    poll_interval: Duration::from_millis(cli.relayer_poll_interval_ms.max(100)),
                },
            )
            .with_readiness_flag(Arc::clone(&ready)),
        ))
    } else {
        None
    };

    let allowed_uids = if cli.allowed_admin_uids.is_empty() {
        vec![unsafe { libc::geteuid() }]
    } else {
        cli.allowed_admin_uids
    };
    let daemon_probe = daemon.clone();
    let admin = Arc::new(AdminEndpoint::new(daemon, allowed_uids.clone()));

    let read_timeout = Duration::from_millis(cli.admin_read_timeout_ms.max(50));
    let drain_timeout = Duration::from_millis(
        cli.drain_timeout_ms
            .max(DEFAULT_ADMIN_DRAIN_TIMEOUT.as_millis().min(100) as u64),
    );
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let admin_server = if let Some(bind_addr) = cli.admin_listen {
        let registry = build_gateway_health_registry(
            Arc::clone(&ready),
            daemon_probe,
            cli.sidecar_socket.clone(),
        );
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
        allowed_uids.clone(),
        DEFAULT_UDS_MAX_CONCURRENT_CLIENTS,
        shutdown_rx.clone(),
        drain_timeout,
    )
    .await?;
    let admin_handle = serve_admin_socket(
        &cli.admin_socket,
        admin,
        allowed_uids,
        DEFAULT_UDS_MAX_CONCURRENT_CLIENTS,
        shutdown_rx.clone(),
        read_timeout,
        drain_timeout,
    )
    .await?;
    ready.store(true, Ordering::SeqCst);

    let relayer_loop_handle = if has_onchain_relayer {
        relayer.as_ref().map(|r| Arc::clone(r).spawn_loop())
    } else {
        None
    };

    let quarantine_relay_handle = if let Some(listen_addr) = cli.quarantine_listen {
        let Some(ref mesh_cfg) = quarantine_mesh else {
            return Err(
                "FAIL_CLOSED: ARKHE_QUARANTINE_LISTEN requires ARKHE_QUARANTINE_MESH_PEERS".into(),
            );
        };
        let Some(ref relayer_arc) = relayer else {
            return Err("FAIL_CLOSED: HeartbeatRelayer not initialized".into());
        };
        if cli.quarantine_allowed_peers.is_empty() {
            return Err(
                "FAIL_CLOSED: ARKHE_QUARANTINE_ALLOWED_PEERS must be non-empty when ARKHE_QUARANTINE_LISTEN is set".into(),
            );
        }
        let relay_svc = GatewayQuarantineRelayService {
            relayer: Arc::clone(relayer_arc),
            allowed_peers: cli.quarantine_allowed_peers.clone(),
            hub_id: mesh_cfg.issuer_hub_id.clone(),
            region_id: mesh_cfg.region_id.clone(),
            signing_key,
        };
        let (local_addr, handle) = relay_svc
            .spawn_mtls_server(
                listen_addr,
                &mesh_cfg.mtls,
                mesh_cfg.rpc_timeout,
                shutdown_rx.clone(),
            )
            .await?;
        tracing::info!(
            quarantine_listen = %local_addr,
            peers = mesh_cfg.peers.len(),
            "gateway FederationQuarantineService mTLS relay listening"
        );
        Some(handle)
    } else {
        None
    };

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
    if let Some(handle) = relayer_loop_handle {
        handle.abort();
        let _ = handle.await;
    }
    if let Some(handle) = quarantine_relay_handle {
        let _ = tokio::time::timeout(drain_timeout, handle).await;
    }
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

/// Constrói o [`HealthRegistry`] fail-closed do `arkhe-safety-gateway` com sondas
/// grosseiras para os sockets locais, `SafetyDaemonClient::query_status` e alcançabilidade
/// do socket downstream do sidecar dentro de [`DEFAULT_CHECK_TIMEOUT`].
fn build_gateway_health_registry(
    ready: Arc<AtomicBool>,
    daemon: SafetyDaemonClient,
    sidecar_socket: PathBuf,
) -> Arc<HealthRegistry> {
    let ready_flag = Arc::clone(&ready);
    let daemon_probe = daemon;
    let sidecar_probe = sidecar_socket;
    Arc::new(
        HealthRegistry::new("arkhe-safety-gateway")
            .with_timeout(DEFAULT_CHECK_TIMEOUT)
            .with_check(SyncHealthCheck::new("gateway_sockets", move || {
                ready_flag.load(Ordering::SeqCst)
            }))
            .with_check(AsyncHealthCheck::new("safety_daemon", move || {
                let daemon = daemon_probe.clone();
                async move {
                    match daemon.query_status().await {
                        Ok(status) if status.ok => ComponentStatus::Ready,
                        _ => ComponentStatus::Unavailable,
                    }
                }
            }))
            .with_check(AsyncHealthCheck::new("sidecar_socket", move || {
                let sidecar = sidecar_probe.clone();
                async move {
                    match tokio::net::UnixStream::connect(&sidecar).await {
                        Ok(_) => ComponentStatus::Ready,
                        Err(_) => ComponentStatus::Unavailable,
                    }
                }
            })),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_kernel::kill_switch_model::EStopState;
    use arkhe_safety_daemon::{ipc::SafetyIpcResponse, watchdog::WatchdogLevel};
    use ed25519_dalek::SigningKey;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    async fn http_get_readyz(addr: SocketAddr) -> (u16, String) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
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
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "arkhe-gateway-readyz-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let daemon_sock = dir.join("daemon.sock");
        let sidecar_sock = dir.join("sidecar.sock");
        let gateway_sock = dir.join("gateway.sock");
        let admin_sock = dir.join("admin.sock");

        // Mock do arkhe-safety-daemon respondendo ao comando Status com flag alternável.
        let daemon_ok = Arc::new(AtomicBool::new(true));
        let daemon_ok_task = Arc::clone(&daemon_ok);
        let daemon_listener = UnixListener::bind(&daemon_sock).unwrap();
        let daemon_task = tokio::spawn(async move {
            while let Ok((stream, _)) = daemon_listener.accept().await {
                let ok_flag = Arc::clone(&daemon_ok_task);
                tokio::spawn(async move {
                    let (reader, mut writer) = stream.into_split();
                    let mut line = String::new();
                    let mut buf = BufReader::new(reader);
                    if buf.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let is_ok = ok_flag.load(Ordering::SeqCst);
                    let reply = SafetyIpcResponse {
                        ok: is_ok,
                        allowed: is_ok,
                        code: if is_ok {
                            "OK".into()
                        } else {
                            "DEGRADED".into()
                        },
                        safety_state: EStopState::Nominal,
                        watchdog_level: WatchdogLevel::Healthy,
                        watchdog_stage: None,
                        hardware_estop_active: false,
                        sto_latched: false,
                        quick_stop_latched: false,
                        audit_healthy: is_ok,
                        clamps_active: false,
                        onchain_heartbeat_fresh: is_ok,
                        onchain_heartbeat_ttl_remaining_ms: Some(10_000),
                        pinned_cpu: None,
                        peer_uid: None,
                        audit_events: 0,
                        external_heartbeat_fresh: is_ok,
                        external_heartbeat_ttl_remaining_secs: Some(10),
                        command_evaluation: None,
                        active_stop_telemetry: None,
                        capability_decision: None,
                        receipt: None,
                        error: None,
                    };
                    let mut bytes = serde_json::to_vec(&reply).unwrap();
                    bytes.push(b'\n');
                    let _ = writer.write_all(&bytes).await;
                    let _ = writer.flush().await;
                });
            }
        });

        // Mock do sidecar Unix socket downstream.
        let sidecar_listener = UnixListener::bind(&sidecar_sock).unwrap();
        let sidecar_task =
            tokio::spawn(
                async move { while let Ok((_stream, _)) = sidecar_listener.accept().await {} },
            );

        let daemon = SafetyDaemonClient::new(&daemon_sock, Duration::from_millis(300));
        let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
        let bridge = Arc::new(JulesBridge::new(
            daemon.clone(),
            &sidecar_sock,
            Duration::from_millis(300),
            signing_key,
            "gateway-readyz-test".to_string(),
            ContentHash::ZERO,
        ));
        let uid = unsafe { libc::geteuid() };
        let admin = Arc::new(AdminEndpoint::new(daemon.clone(), vec![uid]));

        let ready = Arc::new(AtomicBool::new(false));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let registry =
            build_gateway_health_registry(Arc::clone(&ready), daemon.clone(), sidecar_sock.clone());
        let (admin_addr, admin_server) = spawn_loopback_admin_server(
            "127.0.0.1:0".parse().unwrap(),
            registry,
            shutdown_rx.clone(),
        )
        .await
        .unwrap();

        // 1. Antes do bind de serve_jules_bridge e serve_admin_socket, /readyz deve retornar HTTP 503.
        let (pre_status, pre_body) = http_get_readyz(admin_addr).await;
        assert_eq!(
            pre_status, 503,
            "deve retornar 503 antes do bind: {pre_body}"
        );
        let pre_json: serde_json::Value = serde_json::from_str(&pre_body).unwrap();
        assert_eq!(pre_json["ready"], false);
        assert_eq!(pre_json["components"]["gateway_sockets"], "unavailable");
        assert_eq!(pre_json["components"]["safety_daemon"], "ready");
        assert_eq!(pre_json["components"]["sidecar_socket"], "ready");

        // 2. Após bind de ambos os sockets e ativação de `ready`, /readyz deve retornar HTTP 200.
        let jules_handle = serve_jules_bridge(
            &gateway_sock,
            bridge,
            vec![uid],
            DEFAULT_UDS_MAX_CONCURRENT_CLIENTS,
            shutdown_rx.clone(),
            Duration::from_millis(200),
        )
        .await
        .unwrap();
        let admin_handle = serve_admin_socket(
            &admin_sock,
            admin,
            vec![uid],
            DEFAULT_UDS_MAX_CONCURRENT_CLIENTS,
            shutdown_rx.clone(),
            Duration::from_millis(200),
            Duration::from_millis(200),
        )
        .await
        .unwrap();
        ready.store(true, Ordering::SeqCst);

        let (ok_status, ok_body) = http_get_readyz(admin_addr).await;
        assert_eq!(
            ok_status, 200,
            "deve retornar 200 após bind e sondas saudáveis: {ok_body}"
        );
        let ok_json: serde_json::Value = serde_json::from_str(&ok_body).unwrap();
        assert_eq!(ok_json["ready"], true);
        assert_eq!(ok_json["components"]["gateway_sockets"], "ready");
        assert_eq!(ok_json["components"]["safety_daemon"], "ready");
        assert_eq!(ok_json["components"]["sidecar_socket"], "ready");

        // 3. Quando `SafetyDaemonClient::query_status` reporta erro/degradação, /readyz deve virar HTTP 503
        // sem vazar caminhos de socket no payload JSON.
        daemon_ok.store(false, Ordering::SeqCst);
        let (degraded_status, degraded_body) = http_get_readyz(admin_addr).await;
        assert_eq!(
            degraded_status, 503,
            "deve retornar 503 quando safety_daemon está degradado: {degraded_body}"
        );
        let degraded_json: serde_json::Value = serde_json::from_str(&degraded_body).unwrap();
        assert_eq!(degraded_json["ready"], false);
        assert_eq!(degraded_json["components"]["safety_daemon"], "unavailable");
        assert!(
            !degraded_body.contains(&daemon_sock.display().to_string()),
            "payload /readyz não deve vazar caminhos de socket"
        );

        // 4. Restaura daemon e derruba sidecar -> /readyz deve retornar HTTP 503.
        daemon_ok.store(true, Ordering::SeqCst);
        sidecar_task.abort();
        let _ = std::fs::remove_file(&sidecar_sock);
        let (sidecar_down_status, sidecar_down_body) = http_get_readyz(admin_addr).await;
        assert_eq!(
            sidecar_down_status, 503,
            "deve retornar 503 quando sidecar_socket está inacessível: {sidecar_down_body}"
        );
        let sidecar_down_json: serde_json::Value =
            serde_json::from_str(&sidecar_down_body).unwrap();
        assert_eq!(
            sidecar_down_json["components"]["sidecar_socket"],
            "unavailable"
        );

        ready.store(false, Ordering::SeqCst);
        let _ = shutdown_tx.send(true);
        let _ = jules_handle.await;
        let _ = admin_handle.await;
        let _ = tokio::time::timeout(Duration::from_secs(2), admin_server).await;
        daemon_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
