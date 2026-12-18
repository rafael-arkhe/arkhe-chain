//! Binário `arkhe-safety-gateway` — gateway federado de E-stop e relayer on-chain.

use arkhe_federation_proto::FederationQuarantineServiceServer;
use arkhe_health::{axum::spawn_loopback_admin_server, HealthRegistry, SyncHealthCheck};
use arkhe_safety_gateway::{
    admin_socket::{
        serve_admin_socket, AdminEndpoint, DEFAULT_ADMIN_DRAIN_TIMEOUT, DEFAULT_ADMIN_READ_TIMEOUT,
    },
    daemon_client::SafetyDaemonClient,
    jules_bridge::{serve_jules_bridge, JulesBridge, DEFAULT_DRAIN_TIMEOUT},
    jules_wire::ContentHash,
    relayer::{
        CosmWasmXClockObserver, EvmJsonRpcSafetyPlaneClient, HeartbeatRelayer,
        QuarantineMeshConfig, QuarantinePeerEndpoint, RelayerConfig, SafetyPlaneEvmClient,
        UnconfiguredSafetyPlaneClient, UnconfiguredXClockObserver, XClockObserver,
    },
};
use arkhe_safety_transport::load_required_signing_key;
use clap::Parser;
use ed25519_dalek::VerifyingKey;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tokio_stream::wrappers::TcpListenerStream;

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

    /// Lista separada por vírgulas de hubs pares L10 (`hub_id|region_id|url|server_domain|pubkey_hex`).
    #[arg(long, env = "ARKHE_QUARANTINE_PEERS")]
    quarantine_peers: Option<String>,

    /// Caminho da CA mTLS da malha de quarentena L10.
    #[arg(long, env = "ARKHE_FEDERATION_MTLS_CA_CERT")]
    quarantine_mtls_ca_cert: Option<PathBuf>,

    /// Caminho do certificado folha mTLS do gateway na malha L10.
    #[arg(long, env = "ARKHE_FEDERATION_MTLS_CERT")]
    quarantine_mtls_cert: Option<PathBuf>,

    /// Caminho da chave privada mTLS do gateway na malha L10.
    #[arg(long, env = "ARKHE_FEDERATION_MTLS_KEY")]
    quarantine_mtls_key: Option<PathBuf>,

    /// Chaves públicas Ed25519 (hex, separadas por vírgula) confiáveis para assinar `CoherenceReport`.
    #[arg(long, env = "ARKHE_QUARANTINE_TRUSTED_COHERENCE_SIGNERS_HEX")]
    quarantine_trusted_coherence_signers: Option<String>,

    /// Identificador do hub emissor nas ordens `NetworkQuarantineOrder`.
    #[arg(long, env = "ARKHE_HUB_ID", default_value = "arkhe-safety-gateway")]
    quarantine_issuer_hub_id: String,

    /// Identificador de região nas ordens `NetworkQuarantineOrder`.
    #[arg(long, env = "ARKHE_REGION_ID", default_value = "region-default")]
    quarantine_region_id: String,

    /// TTL em segundos das ordens `NetworkQuarantineOrder` emitidas pelo gateway.
    #[arg(long, env = "ARKHE_QUARANTINE_TTL_SECS", default_value_t = 300)]
    quarantine_ttl_secs: i64,

    /// Timeout RPC em milissegundos para chamadas da malha de quarentena L10.
    #[arg(long, env = "ARKHE_QUARANTINE_RPC_TIMEOUT_MS", default_value_t = 5000)]
    quarantine_rpc_timeout_ms: u64,

    /// Endereço gRPC mTLS opcional para expor `FederationQuarantineService` no gateway.
    #[arg(long, env = "ARKHE_QUARANTINE_GRPC_LISTEN")]
    quarantine_listen: Option<SocketAddr>,

    /// Identidades SAN DNS permitidas no servidor gRPC de quarentena do gateway.
    #[arg(
        long,
        env = "ARKHE_QUARANTINE_ALLOWED_PEERS",
        default_value = "runtime.arkhe.local,gateway.arkhe.local"
    )]
    quarantine_allowed_peers: String,

    /// URL LCD opcional do nó Juno para o observador `xclock-heartbeat-supervisor`.
    #[arg(long, env = "ARKHE_JUNO_LCD_URL")]
    juno_lcd_url: Option<String>,

    /// Endereço do contrato CosmWasm `xclock-heartbeat-supervisor`.
    #[arg(long, env = "ARKHE_XCLOCK_CONTRACT")]
    xclock_contract: Option<String>,

    /// URL JSON-RPC EVM opcional para o cliente `SafetyPlane.sol`.
    #[arg(long, env = "ARKHE_EVM_RPC_URL")]
    evm_rpc_url: Option<String>,

    /// Endereço do contrato `SafetyPlane.sol`.
    #[arg(long, env = "ARKHE_SAFETY_PLANE_CONTRACT")]
    safety_plane_contract: Option<String>,

    /// Endereço remetente autorizado do relayer em `SafetyPlane.sol`.
    #[arg(long, env = "ARKHE_RELAYER_FROM")]
    relayer_from: Option<String>,

    /// TTL em segundos do heartbeat sincronizado pelo `HeartbeatRelayer`.
    #[arg(long, env = "ARKHE_RELAYER_HEARTBEAT_TTL_SECS", default_value_t = 30)]
    relayer_heartbeat_ttl_secs: u64,

    /// Intervalo em milissegundos do loop periódico do `HeartbeatRelayer`.
    #[arg(long, env = "ARKHE_RELAYER_POLL_INTERVAL_MS", default_value_t = 5000)]
    relayer_poll_interval_ms: u64,
}

fn parse_verifying_key_list(raw: &str, var_name: &str) -> Result<Vec<VerifyingKey>, String> {
    let mut keys = Vec::new();
    for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let bytes = hex::decode(entry)
            .map_err(|e| format!("FAIL_CLOSED: hex inválido em {var_name}: {e}"))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| format!("FAIL_CLOSED: chave em {var_name} deve ter 32 bytes (64 hex)"))?;
        let vk = VerifyingKey::from_bytes(&arr)
            .map_err(|e| format!("FAIL_CLOSED: chave Ed25519 inválida em {var_name}: {e}"))?;
        if !keys.contains(&vk) {
            keys.push(vk);
        }
    }
    Ok(keys)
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

    let relayer_signing_key = signing_key.clone();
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

    let quarantine_mesh_enabled = cli.quarantine_peers.is_some() || cli.quarantine_listen.is_some();
    let onchain_relayer_enabled = cli.juno_lcd_url.is_some()
        || cli.xclock_contract.is_some()
        || cli.evm_rpc_url.is_some()
        || cli.safety_plane_contract.is_some();

    let (quarantine_server_handle, relayer_loop_handle, quarantine_bound_addr) =
        if quarantine_mesh_enabled || onchain_relayer_enabled {
            let (supervisor, onchain, spawn_onchain_loop): (
                Arc<dyn XClockObserver>,
                Arc<dyn SafetyPlaneEvmClient>,
                bool,
            ) = if onchain_relayer_enabled {
                let juno_lcd_url = cli.juno_lcd_url.clone().ok_or_else(|| {
                    "FAIL_CLOSED: ARKHE_JUNO_LCD_URL é obrigatório quando o relayer on-chain está ativo"
                        .to_string()
                })?;
                let xclock_contract = cli.xclock_contract.clone().ok_or_else(|| {
                    "FAIL_CLOSED: ARKHE_XCLOCK_CONTRACT é obrigatório quando o relayer on-chain está ativo"
                        .to_string()
                })?;
                let evm_rpc_url = cli.evm_rpc_url.clone().ok_or_else(|| {
                    "FAIL_CLOSED: ARKHE_EVM_RPC_URL é obrigatório quando o relayer on-chain está ativo"
                        .to_string()
                })?;
                let safety_plane_contract = cli.safety_plane_contract.clone().ok_or_else(|| {
                    "FAIL_CLOSED: ARKHE_SAFETY_PLANE_CONTRACT é obrigatório quando o relayer on-chain está ativo"
                        .to_string()
                })?;
                let relayer_from = cli.relayer_from.clone().ok_or_else(|| {
                    "FAIL_CLOSED: ARKHE_RELAYER_FROM é obrigatório quando o relayer on-chain está ativo"
                        .to_string()
                })?;
                (
                    Arc::new(CosmWasmXClockObserver::new(juno_lcd_url, xclock_contract)),
                    Arc::new(EvmJsonRpcSafetyPlaneClient::new(
                        evm_rpc_url,
                        safety_plane_contract,
                        relayer_from,
                    )),
                    true,
                )
            } else {
                (
                    Arc::new(UnconfiguredXClockObserver),
                    Arc::new(UnconfiguredSafetyPlaneClient),
                    false,
                )
            };

            let mut relayer = HeartbeatRelayer::new(
                supervisor,
                onchain,
                daemon,
                RelayerConfig {
                    heartbeat_ttl_secs: cli.relayer_heartbeat_ttl_secs,
                    poll_interval: Duration::from_millis(cli.relayer_poll_interval_ms.max(100)),
                },
            );

            let mut server_tls = None;
            if quarantine_mesh_enabled {
                let peers_raw = cli.quarantine_peers.as_deref().ok_or_else(|| {
                    "FAIL_CLOSED: ARKHE_QUARANTINE_PEERS é obrigatório para ativar a malha de quarentena L10"
                        .to_string()
                })?;
                let peers = QuarantinePeerEndpoint::parse_list(peers_raw)?;
                let ca_path = cli.quarantine_mtls_ca_cert.as_deref().ok_or_else(|| {
                    "FAIL_CLOSED: ARKHE_FEDERATION_MTLS_CA_CERT é obrigatório para a malha de quarentena L10"
                        .to_string()
                })?;
                let cert_path = cli.quarantine_mtls_cert.as_deref().ok_or_else(|| {
                    "FAIL_CLOSED: ARKHE_FEDERATION_MTLS_CERT é obrigatório para a malha de quarentena L10"
                        .to_string()
                })?;
                let key_path = cli.quarantine_mtls_key.as_deref().ok_or_else(|| {
                    "FAIL_CLOSED: ARKHE_FEDERATION_MTLS_KEY é obrigatório para a malha de quarentena L10"
                        .to_string()
                })?;
                let mtls = QuarantineMeshConfig::load_mtls(ca_path, cert_path, key_path)?;
                server_tls = Some(mtls.server_tls_config());

                let mut trusted_signers = vec![relayer_signing_key.verifying_key()];
                if let Some(ref raw_signers) = cli.quarantine_trusted_coherence_signers {
                    for vk in parse_verifying_key_list(
                        raw_signers,
                        "ARKHE_QUARANTINE_TRUSTED_COHERENCE_SIGNERS_HEX",
                    )? {
                        if !trusted_signers.contains(&vk) {
                            trusted_signers.push(vk);
                        }
                    }
                }
                relayer = relayer.with_quarantine_mesh(QuarantineMeshConfig {
                    issuer_hub_id: cli.quarantine_issuer_hub_id.clone(),
                    region_id: cli.quarantine_region_id.clone(),
                    signing_key: relayer_signing_key,
                    trusted_coherence_signers: trusted_signers,
                    mtls,
                    peers,
                    quarantine_ttl_secs: cli.quarantine_ttl_secs.max(1),
                    rpc_timeout: Duration::from_millis(cli.quarantine_rpc_timeout_ms.max(100)),
                });
            }

            let relayer = Arc::new(relayer);
            let (q_handle, q_addr) = if let Some(listen_addr) = cli.quarantine_listen {
                let tls_cfg = server_tls.ok_or_else(|| {
                    "FAIL_CLOSED: configuração mTLS ausente para o servidor gRPC de quarentena"
                        .to_string()
                })?;
                let listener = tokio::net::TcpListener::bind(listen_addr)
                    .await
                    .map_err(|e| {
                        format!(
                            "FAIL_CLOSED: falha ao abrir listener gRPC de quarentena em {listen_addr}: {e}"
                        )
                    })?;
                let bound = listener.local_addr().map_err(|e| {
                    format!("FAIL_CLOSED: falha ao consultar endereço local de quarentena: {e}")
                })?;
                let allowed_peers: Vec<String> = cli
                    .quarantine_allowed_peers
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect();
                let service = relayer.quarantine_service(allowed_peers);
                let incoming = TcpListenerStream::new(listener);
                let mut q_shutdown = shutdown_rx.clone();
                let mut server_builder = tonic::transport::Server::builder()
                    .tls_config(tls_cfg)
                    .map_err(|e| {
                        format!("FAIL_CLOSED: falha ao configurar TLS de quarentena: {e}")
                    })?;
                let handle = tokio::spawn(async move {
                    let res = server_builder
                        .add_service(FederationQuarantineServiceServer::new(service))
                        .serve_with_incoming_shutdown(incoming, async move {
                            let _ = q_shutdown.wait_for(|v| *v).await;
                        })
                        .await;
                    if let Err(err) = res {
                        tracing::error!(
                            error = %err,
                            "servidor gRPC de quarentena do arkhe-safety-gateway encerrou com erro"
                        );
                    }
                });
                (Some(handle), Some(bound))
            } else {
                (None, None)
            };

            let loop_handle = if spawn_onchain_loop {
                Some(Arc::clone(&relayer).spawn_loop())
            } else {
                None
            };
            (q_handle, loop_handle, q_addr)
        } else {
            (None, None, None)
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
        quarantine_listen = ?quarantine_bound_addr,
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
    if let Some(handle) = quarantine_server_handle {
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
