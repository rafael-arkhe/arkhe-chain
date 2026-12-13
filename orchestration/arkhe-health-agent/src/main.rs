//! Binario `arkhe-health-agent` — sidecar de baixo consumo para sondas `/healthz` e `/readyz`.

use arkhe_health_agent::{
    cache::spawn_probe_runner,
    config::AgentConfig,
    probers::build_probers,
    server::{router, AppState},
};
use clap::Parser;
use std::{net::SocketAddr, path::PathBuf, time::Duration};
use tokio::{net::TcpListener, sync::watch};
use tracing::{error, info};

#[derive(Debug, Parser)]
#[command(
    name = "arkhe-health-agent",
    about = "Agente sidecar fora de processo para sondas /healthz e /readyz dos servicos Arkhe"
)]
struct Args {
    /// Caminho para o manifesto declarativo TOML ou YAML de sondas.
    #[arg(long, env = "ARKHE_HEALTH_CONFIG")]
    config: PathBuf,

    /// Sobrescreve o endereco de escuta HTTP (ex.: 127.0.0.1:9091 ou 0.0.0.0:9091).
    #[arg(long, env = "ARKHE_HEALTH_LISTEN")]
    listen: Option<String>,

    /// Sobrescreve o intervalo de cache das sondas em milissegundos.
    #[arg(long, env = "ARKHE_HEALTH_INTERVAL_MS")]
    interval_ms: Option<u64>,
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                let _ = sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    // Runtime compacto (2 worker threads) para manter RSS bem abaixo do limite de 32 MiB.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("falha ao criar runtime tokio");

    if let Err(err) = rt.block_on(run()) {
        error!("arkhe-health-agent: {err}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let args = Args::parse();
    let mut cfg = AgentConfig::load_from_path(&args.config)?;
    if let Some(listen) = args.listen {
        cfg.listen = listen;
    }
    if let Some(interval_ms) = args.interval_ms {
        cfg.probe_interval_ms = interval_ms;
    }
    cfg.validate()?;

    let listen_addr: SocketAddr = cfg
        .listen
        .parse()
        .map_err(|e| format!("endereco de escuta invalido: {e}"))?;
    let probers = build_probers(&cfg.probes)?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (snapshot_rx, runner_handle) =
        spawn_probe_runner(probers, cfg.probe_interval(), shutdown_rx).await;

    let app = router(AppState {
        service: cfg.service.clone(),
        snapshot_rx,
    });

    let listener = TcpListener::bind(listen_addr)
        .await
        .map_err(|e| format!("falha ao escutar em {listen_addr}: {e}"))?;

    info!(
        service = %cfg.service,
        listen = %listen_addr,
        interval_ms = cfg.probe_interval_ms,
        probes = cfg.probes.len(),
        "arkhe-health-agent iniciado"
    );

    let grace_ms = cfg.shutdown_grace_ms;
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            let _ = shutdown_tx.send(true);
            if grace_ms > 0 {
                tokio::time::sleep(Duration::from_millis(grace_ms)).await;
            }
        })
        .await
        .map_err(|e| format!("erro no servidor HTTP: {e}"))?;

    let _ = runner_handle.await;
    info!("arkhe-health-agent encerrado com seguranca");
    Ok(())
}
