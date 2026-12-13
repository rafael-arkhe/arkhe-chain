use arkhe_p2p_health::P2pHealthBootstrap;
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

    let port: u16 = std::env::var("OMNINODE_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(9001);
    let health_addr: SocketAddr = std::env::var("OMNINODE_HEALTH_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:9002".into())
        .parse()
        .expect("OMNINODE_HEALTH_ADDR deve ser um SocketAddr válido");
    let metrics_addr: SocketAddr = std::env::var("OMNINODE_METRICS_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:9101".into())
        .parse()
        .expect("OMNINODE_METRICS_ADDR deve ser um SocketAddr válido");

    if let Err(err) = arkhe_observability::spawn_metrics_http_server(metrics_addr, "omninode").await
    {
        tracing::error!(
            service = "omninode",
            error = %err,
            "Erro ao iniciar endpoint /metrics do OmniNode"
        );
    }

    let storage = ChunkStorage::new();
    let server = OmniNodeServer::new(storage, port);

    let health = match server
        .register_health_checks(P2pHealthBootstrap::new("omninode"))
        .spawn(health_addr)
        .await
    {
        Ok(handle) => {
            tracing::info!(
                service = "omninode",
                health_addr = %handle.health_addr(),
                "Sondas HTTP do OmniNode escutando em loopback (/healthz e /readyz)"
            );
            handle
        }
        Err(err) => {
            tracing::error!(
                service = "omninode",
                health_addr = %health_addr,
                error = %err,
                "Erro ao iniciar servidor de saúde em loopback do OmniNode"
            );
            arkhe_telemetry::shutdown(telemetry).await;
            std::process::exit(1);
        }
    };

    let listener = match server.bind().await {
        Ok(listener) => listener,
        Err(err) => {
            health.mark_unhealthy();
            tracing::error!(
                service = "omninode",
                port,
                error = %err,
                "Erro ao vincular listener TCP do OmniNode"
            );
            arkhe_telemetry::shutdown(telemetry).await;
            std::process::exit(1);
        }
    };

    let local_addr = match listener.local_addr() {
        Ok(addr) => addr,
        Err(err) => {
            health.mark_unhealthy();
            tracing::error!(
                service = "omninode",
                error = %err,
                "Erro ao obter endereço local vinculado do OmniNode"
            );
            arkhe_telemetry::shutdown(telemetry).await;
            std::process::exit(1);
        }
    };

    health.set_listener_addr(local_addr);
    health.beat();
    tracing::info!(
        service = "omninode",
        listen = %local_addr,
        "Servidor OmniNode escutando e pronto para sondas ativas"
    );

    if let Err(err) = server
        .serve_with_heartbeat(listener, Some(health.heartbeat()))
        .await
    {
        health.clear_listener_addr();
        health.mark_unhealthy();
        tracing::error!(
            service = "omninode",
            error = %err,
            "Erro ao executar servidor OmniNode"
        );
        telemetry.shutdown().await;
        std::process::exit(1);
    }

    health.clear_listener_addr();
    health.mark_unhealthy();
    telemetry.shutdown().await;
}
