use omninode_service::health::{spawn_loopback_health_server, OmniNodeHealthState};
use omninode_service::server::OmniNodeServer;
use omninode_service::storage::ChunkStorage;
use std::net::SocketAddr;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .json()
        .flatten_event(true)
        .with_current_span(true)
        .with_span_list(false)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,omninode_service=info".into()),
        )
        .init();

    tracing::info!(service = "omninode", "Iniciando serviço Arkhe OmniNode");
    let metrics_addr: SocketAddr = std::env::var("OMNINODE_METRICS_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:9101".into())
        .parse()
        .expect("OMNINODE_METRICS_ADDR must be a valid SocketAddr");
    if let Err(err) = arkhe_observability::spawn_metrics_http_server(metrics_addr, "omninode").await
    {
        tracing::error!(
            service = "omninode",
            error = %err,
            "Erro ao iniciar endpoint /metrics do OmniNode"
        );
    }
    let storage = ChunkStorage::new();
    let server = OmniNodeServer::new(storage, 9001);
    health_state.set_ready(true);
    tracing::info!(
        service = "omninode",
        port = 9001,
        "Servidor OmniNode inicializado"
    );
    if let Err(err) = server.run().await {
        health_state.set_ready(false);
        tracing::error!(service = "omninode", error = %err, "Erro ao executar servidor OmniNode");
        std::process::exit(1);
    }
}
