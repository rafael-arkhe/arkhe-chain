use omninode_service::health::spawn_loopback_health_server;
use omninode_service::server::OmniNodeServer;
use omninode_service::storage::ChunkStorage;
use std::net::SocketAddr;

#[tokio::main]
async fn main() {
    let _telemetry = arkhe_telemetry::init("omninode", "info,omninode_service=info")
        .await
        .expect("falha ao inicializar telemetria do OmniNode");
    tracing::info!(service = "omninode", "Iniciando serviço Arkhe OmniNode");

    let health_addr: SocketAddr = std::env::var("OMNINODE_HEALTH_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:9002".into())
        .parse()
        .expect("OMNINODE_HEALTH_ADDR must be a valid SocketAddr");

    let storage = ChunkStorage::new();
    let server = OmniNodeServer::new(storage, 9001);
    let health_state = server.health_state();

    let _health_task = match spawn_loopback_health_server(health_addr, health_state.clone()).await {
        Ok((addr, handle)) => {
            tracing::info!(
                service = "omninode",
                health_addr = %addr,
                "OmniNode HTTP probes listening on /healthz and /readyz"
            );
            Some(handle)
        }
        Err(err) => {
            tracing::error!(
                service = "omninode",
                health_addr = %health_addr,
                error = %err,
                "OmniNode health probe error"
            );
            std::process::exit(1);
        }
    };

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

    tracing::info!(
        service = "omninode",
        port = 9001,
        "Servidor OmniNode inicializado"
    );
    if let Err(err) = server.run(health_state.clone()).await {
        health_state.set_listener_bound(false);
        tracing::error!(service = "omninode", error = %err, "Erro ao executar servidor OmniNode");
        std::process::exit(1);
    }
}
