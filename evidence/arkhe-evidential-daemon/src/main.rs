#![forbid(unsafe_code)]
//! Binário standalone `arkhe-evidential-daemon`.

use arkhe_evidential_daemon::{
    protocol::EvidentialPeerPolicy, serve_unix_socket, EvidentialDaemonEngine,
    FileLedgerEvidenceAnchor, MlDsa65DaemonSigner,
};
use clap::Parser;
use std::path::PathBuf;
use std::sync::Arc;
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
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .json()
        .init();

    if let Err(err) = run().await {
        eprintln!("arkhe-evidential-daemon (fail-closed): {err}");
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

async fn run() -> Result<(), String> {
    let cli = Cli::parse();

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

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_handle = serve_unix_socket(
        &cli.socket,
        engine,
        shutdown_rx,
        arkhe_evidential_daemon::server::DEFAULT_PEER_READ_TIMEOUT,
        arkhe_evidential_daemon::server::DEFAULT_DRAIN_TIMEOUT,
    )
    .await
    .map_err(|e| e.to_string())?;

    tracing::info!(
        socket = %cli.socket.display(),
        wal = %cli.wal_path.display(),
        "arkhe-evidential-daemon iniciado com sucesso"
    );

    wait_for_shutdown_signal().await;
    let _ = shutdown_tx.send(true);
    let _ = server_handle.await;
    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("registrar handler SIGTERM");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
