#![forbid(unsafe_code)]
//! Binário standalone `arkhe-evidential-daemon`.

use arkhe_evidential_daemon::{
    protocol::EvidentialPeerPolicy,
    serve_unix_socket,
    server::{DEFAULT_DRAIN_TIMEOUT, DEFAULT_PEER_READ_TIMEOUT},
    EvidentialDaemonEngine, FileLedgerEvidenceAnchor, MlDsa65DaemonSigner,
};
use arkhe_health::{
    axum::spawn_loopback_admin_server, AsyncHealthCheck, ComponentStatus, HealthRegistry,
    SyncHealthCheck,
};
use clap::Parser;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

#[derive(Debug, Parser)]
#[command(
    name = "arkhe-evidential-daemon",
    about = "Daemon evidencial isolado fora do processo para arkhe-wormgraph (0o600, SO_PEERCRED, ML-DSA-65, âncora-antes-do-WAL)."
)]
struct Cli {
    /// Caminho do socket Unix restrito (`0o600`).
    #[arg(long)]
    socket: PathBuf,

    /// Caminho do arquivo WAL evidencial append-only.
    #[arg(long)]
    wal_path: PathBuf,

    /// Caminho do ledger da autoridade de ancoragem (separado do WAL).
    #[arg(long)]
    anchor_ledger_path: PathBuf,

    /// Seed hexadecimal (32 bytes) da chave `ML-DSA-65` do daemon (ou env `ARKHE_EVIDENTIAL_SIGNING_KEY_SEED_HEX`).
    #[arg(long)]
    signing_key_seed_hex: Option<String>,

    /// Chave pública `ML-DSA-65` fixada esperada para o daemon (ou env `ARKHE_EVIDENTIAL_PINNED_PUBLIC_KEY_HEX`).
    #[arg(long)]
    pinned_public_key_hex: Option<String>,

    /// Seed hexadecimal (32 bytes) da chave `ML-DSA-65` da autoridade de ancoragem (ou env `ARKHE_EVIDENTIAL_ANCHOR_SIGNING_KEY_SEED_HEX`).
    #[arg(long)]
    anchor_signing_key_seed_hex: Option<String>,

    /// Chave pública `ML-DSA-65` fixada da autoridade de ancoragem (ou env `ARKHE_EVIDENTIAL_PINNED_ANCHOR_PUBLIC_KEY_HEX`).
    #[arg(long)]
    pinned_anchor_public_key_hex: Option<String>,

    /// Lista separada por vírgulas de UIDs autorizados via `SO_PEERCRED` (obrigatória).
    #[arg(long, value_delimiter = ',')]
    allowed_uids: Vec<u32>,

    /// Lista opcional separada por vírgulas de PIDs autorizados via `SO_PEERCRED`.
    #[arg(long, value_delimiter = ',')]
    allowed_pids: Option<Vec<i32>>,

    /// Identificador da autoridade de ancoragem.
    #[arg(long, default_value = "arkhe-evidential-anchor-v1")]
    anchor_id: String,

    /// Endereço loopback opcional (`127.0.0.1:<porta>` ou `[::1]:<porta>`) para `/healthz`, `/readyz` e `/metrics` (ou env `ARKHE_EVIDENTIAL_DAEMON_ADMIN_LISTEN`).
    #[arg(long)]
    admin_listen: Option<SocketAddr>,

    /// Timeout de leitura/ociosidade em milissegundos por peer no socket Unix.
    #[arg(long, default_value_t = DEFAULT_PEER_READ_TIMEOUT.as_millis() as u64)]
    peer_read_timeout_ms: u64,

    /// Timeout de drenagem graciosa em milissegundos ao receber SIGTERM/SIGINT.
    #[arg(long, default_value_t = DEFAULT_DRAIN_TIMEOUT.as_millis() as u64)]
    drain_timeout_ms: u64,

    /// Caminho opcional do arquivo de heartbeat atualizado periodicamente para o `arkhe-health-agent`.
    #[arg(long)]
    heartbeat_file: Option<PathBuf>,

    /// Endereço loopback opcional (ex.: `127.0.0.1:9104`) para expor `/metrics` síncrono sem `axum`.
    #[arg(long)]
    metrics_addr: Option<String>,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let telemetry = match arkhe_telemetry::init(
        "arkhe-evidential-daemon",
        "info,arkhe_evidential_daemon=info",
    )
    .await
    {
        Ok(guard) => guard,
        Err(err) => {
            eprintln!(
                "arkhe-evidential-daemon (fail-closed): falha ao inicializar telemetria: {err}"
            );
            std::process::exit(1);
        }
    };

    let result = run(cli).await;
    if let Err(err) = &result {
        tracing::error!(
            service = "arkhe-evidential-daemon",
            error = %err,
            "arkhe-evidential-daemon encerrou com erro (fail-closed)"
        );
        eprintln!("arkhe-evidential-daemon (fail-closed): {err}");
    }
    arkhe_telemetry::shutdown(telemetry).await;
    if result.is_err() {
        std::process::exit(1);
    }
}

fn resolve_required_arg(
    arg: Option<String>,
    env_var: &str,
    err_msg: &str,
) -> Result<String, String> {
    if let Some(val) = arg.filter(|s| !s.trim().is_empty()) {
        return Ok(val);
    }
    if let Ok(val) = std::env::var(env_var) {
        if !val.trim().is_empty() {
            return Ok(val);
        }
    }
    Err(err_msg.to_string())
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

async fn run(cli: Cli) -> Result<(), String> {
    let signing_seed = resolve_required_arg(
        cli.signing_key_seed_hex,
        "ARKHE_EVIDENTIAL_SIGNING_KEY_SEED_HEX",
        "chave ML-DSA-65 obrigatória ausente (--signing-key-seed-hex / ARKHE_EVIDENTIAL_SIGNING_KEY_SEED_HEX)",
    )?;
    let pinned_pk = resolve_required_arg(
        cli.pinned_public_key_hex,
        "ARKHE_EVIDENTIAL_PINNED_PUBLIC_KEY_HEX",
        "chave pública ML-DSA-65 fixada obrigatória ausente (--pinned-public-key-hex / ARKHE_EVIDENTIAL_PINNED_PUBLIC_KEY_HEX)",
    )?;
    let anchor_seed = resolve_required_arg(
        cli.anchor_signing_key_seed_hex,
        "ARKHE_EVIDENTIAL_ANCHOR_SIGNING_KEY_SEED_HEX",
        "seed ML-DSA-65 da âncora obrigatória ausente (--anchor-signing-key-seed-hex / ARKHE_EVIDENTIAL_ANCHOR_SIGNING_KEY_SEED_HEX)",
    )?;
    let pinned_anchor_pk = resolve_required_arg(
        cli.pinned_anchor_public_key_hex,
        "ARKHE_EVIDENTIAL_PINNED_ANCHOR_PUBLIC_KEY_HEX",
        "chave pública ML-DSA-65 fixada da âncora ausente (--pinned-anchor-public-key-hex / ARKHE_EVIDENTIAL_PINNED_ANCHOR_PUBLIC_KEY_HEX)",
    )?;
    let admin_listen =
        resolve_optional_socket_addr(cli.admin_listen, "ARKHE_EVIDENTIAL_DAEMON_ADMIN_LISTEN")?;

    let peer_policy =
        EvidentialPeerPolicy::new(cli.allowed_uids, cli.allowed_pids).map_err(|e| e.to_string())?;
    let daemon_signer = Arc::new(
        MlDsa65DaemonSigner::from_seed_hex_with_pinned_pk(&signing_seed, &pinned_pk)
            .map_err(|e| e.to_string())?,
    );
    let anchor_signer =
        MlDsa65DaemonSigner::from_seed_hex_with_pinned_pk(&anchor_seed, &pinned_anchor_pk)
            .map_err(|e| e.to_string())?;
    let anchor = Arc::new(FileLedgerEvidenceAnchor::new(
        cli.anchor_id,
        &cli.anchor_ledger_path,
        anchor_signer,
    ));

    let engine = Arc::new(
        EvidentialDaemonEngine::open(
            &cli.wal_path,
            peer_policy,
            daemon_signer,
            anchor,
            pinned_anchor_pk,
        )
        .await
        .map_err(|e| e.to_string())?,
    );

    let read_timeout = Duration::from_millis(cli.peer_read_timeout_ms.max(50));
    let drain_timeout = Duration::from_millis(cli.drain_timeout_ms.max(100));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let metrics_handle = if let Some(ref addr) = cli.metrics_addr {
        Some(
            arkhe_observability::spawn_loopback_sync_metrics_server(
                addr,
                "arkhe-evidential-daemon",
            )
            .map_err(|e| format!("falha ao iniciar servidor /metrics em {addr}: {e}"))?,
        )
    } else {
        None
    };

    let ready = Arc::new(AtomicBool::new(false));
    let ready_flag = Arc::clone(&ready);
    let admin_server = if let Some(bind_addr) = admin_listen {
        let engine_probe = Arc::clone(&engine);
        let registry = Arc::new(
            HealthRegistry::new("arkhe-evidential-daemon")
                .with_check(SyncHealthCheck::new("evidential_socket", move || {
                    ready_flag.load(Ordering::SeqCst)
                }))
                .with_check(AsyncHealthCheck::new("evidential_storage", move || {
                    let engine = Arc::clone(&engine_probe);
                    async move {
                        ComponentStatus::from_ready(engine.probe_storage_health().await.is_ok())
                    }
                })),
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

    let server_handle = serve_unix_socket(
        &cli.socket,
        engine,
        shutdown_rx.clone(),
        read_timeout,
        drain_timeout,
    )
    .await
    .map_err(|e| e.to_string())?;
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
        socket = %cli.socket.display(),
        wal = %cli.wal_path.display(),
        metrics_addr = ?metrics_handle.as_ref().map(|h| h.local_addr().to_string()),
        "arkhe-evidential-daemon iniciado com sucesso"
    );

    arkhe_telemetry::shutdown_signal().await;
    tracing::info!("sinal de encerramento recebido; drenando conexões do daemon evidencial");
    ready.store(false, Ordering::SeqCst);
    let _ = shutdown_tx.send(true);
    let _ = server_handle.await;
    if let Some(handle) = heartbeat_handle {
        let _ = handle.await;
    }
    if let Some(handle) = admin_server {
        let _ = tokio::time::timeout(drain_timeout, handle).await;
    }
    if let Some(handle) = metrics_handle {
        handle.shutdown();
    }
    Ok(())
}
