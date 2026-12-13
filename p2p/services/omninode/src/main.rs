use omninode_service::health::{spawn_loopback_health_server, OmniNodeHealthState};
use omninode_service::server::OmniNodeServer;
use omninode_service::storage::ChunkStorage;
use std::net::SocketAddr;

#[tokio::main]
async fn main() {
    let telemetry = arkhe_telemetry::init("omninode", "info,omninode_service=info")
        .await
        .expect("falha ao inicializar telemetria do OmniNode");
    let _ = arkhe_observability::prometheus_handle();
    metrics::describe_histogram!(
        "omninode_request_duration_seconds",
        "Latência das requisições TCP do OmniNode em segundos."
    );
    tracing::info!(service = "omninode", "Iniciando serviço Arkhe OmniNode");

    let health_addr: SocketAddr = std::env::var("OMNINODE_HEALTH_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:9002".into())
        .parse()
        .expect("OMNINODE_HEALTH_ADDR must be a valid SocketAddr");
    let health_state = OmniNodeHealthState::new(false);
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
                "Erro ao iniciar endpoint de saúde do OmniNode"
            );
            arkhe_telemetry::shutdown(telemetry).await;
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

    let storage = ChunkStorage::new();
    let server = OmniNodeServer::new(storage, 9001);
    health_state.set_ready(true);
    tracing::info!(
        service = "omninode",
        port = 9001,
        "Servidor OmniNode inicializado"
    );
    let exit_code = match server.run().await {
        Ok(()) => 0,
        Err(err) => {
            health_state.set_ready(false);
            tracing::error!(service = "omninode", error = %err, "Erro ao executar servidor OmniNode");
            1
        }
    };
    arkhe_telemetry::shutdown(telemetry).await;
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}
