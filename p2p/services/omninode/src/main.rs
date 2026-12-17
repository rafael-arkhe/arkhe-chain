use omninode_service::health::{spawn_loopback_health_server, OmniNodeHealthMonitor};
use omninode_service::server::OmniNodeServer;
use omninode_service::storage::ChunkStorage;
use std::net::SocketAddr;

#[tokio::main]
async fn main() {
    let telemetry = arkhe_telemetry::init("omninode", "info,omninode_service=info")
        .await
        .expect("falha ao inicializar telemetria do OmniNode");
    tracing::info!(service = "omninode", "Iniciando serviço Arkhe OmniNode");

    let port: u16 = std::env::var("OMNINODE_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(9001);
    let health_addr: SocketAddr = std::env::var("OMNINODE_HEALTH_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:9002".into())
        .parse()
        .expect("OMNINODE_HEALTH_ADDR must be a valid SocketAddr");
    let db_path = std::env::var("OMNINODE_DB_PATH")
        .unwrap_or_else(|_| "/var/lib/arkhe/omninode.sqlite".into());

    let storage = match ChunkStorage::open(&db_path) {
        Ok(storage) => storage,
        Err(err) => {
            tracing::error!(
                service = "omninode",
                db_path = %db_path,
                error = %err,
                "Falha ao abrir armazenamento SQLite WAL do OmniNode"
            );
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };

    let server = OmniNodeServer::new(storage, port);
    let health = OmniNodeHealthMonitor::new(&server);

    let health_task = match spawn_loopback_health_server(health_addr, health.registry()).await {
        Ok((addr, handle)) => {
            tracing::info!(
                service = "omninode",
                health_addr = %addr,
                "Sondas HTTP do OmniNode escutando em /healthz, /readyz e /metrics"
            );
            handle
        }
        Err(err) => {
            tracing::error!(
                service = "omninode",
                health_addr = %health_addr,
                error = %err,
                "Erro ao iniciar servidor de saúde do OmniNode"
            );
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };

    tracing::info!(
        service = "omninode",
        port,
        db_path = %db_path,
        "Servidor OmniNode inicializado"
    );
    let exit_code = if let Err(err) = server
        .run_until_shutdown_with_health(arkhe_telemetry::shutdown_signal(), &health)
        .await
    {
        health.mark_unhealthy();
        tracing::error!(service = "omninode", error = %err, "Erro ao executar servidor OmniNode");
        1
    } else {
        tracing::info!(
            service = "omninode",
            "Servidor OmniNode encerrado de forma graciosa"
        );
        0
    };
    health_task.abort();
    telemetry.shutdown().await;
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}
