use omninode_service::health::{spawn_loopback_health_server, OmniNodeHealthMonitor};
use omninode_service::server::OmniNodeServer;
use omninode_service::storage::ChunkStorage;
use std::net::SocketAddr;
use std::path::PathBuf;

#[tokio::main]
async fn main() {
    let telemetry = arkhe_telemetry::init("omninode", "info,omninode_service=info")
        .await
        .expect("falha ao inicializar telemetria do OmniNode");
    tracing::info!(service = "omninode", "Iniciando serviço Arkhe OmniNode");

    let health_addr: SocketAddr = std::env::var("OMNINODE_HEALTH_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:9002".into())
        .parse()
        .expect("OMNINODE_HEALTH_ADDR deve ser um SocketAddr válido");

    let port: u16 = std::env::var("OMNINODE_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(9001);

    let bind_addr: Option<SocketAddr> = std::env::var("OMNINODE_BIND_ADDR").ok().map(|v| {
        v.parse()
            .expect("OMNINODE_BIND_ADDR deve ser um SocketAddr válido")
    });

    let storage_path: PathBuf = std::env::var("OMNINODE_STORAGE_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/var/lib/arkhe/omninode_chunks.db"));

    let storage = match ChunkStorage::open(&storage_path) {
        Ok(storage) => storage,
        Err(err) => {
            tracing::error!(
                service = "omninode",
                storage_path = %storage_path.display(),
                error = %err,
                "Falha ao abrir armazenamento SQLite WAL de chunks do OmniNode"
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
                "Sondas HTTP e métricas do OmniNode escutando em /healthz, /readyz e /metrics"
            );
            handle
        }
        Err(err) => {
            tracing::error!(
                service = "omninode",
                health_addr = %health_addr,
                error = %err,
                "Erro ao iniciar servidor de saúde e métricas do OmniNode"
            );
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };

    let listener = match if let Some(addr) = bind_addr {
        tokio::net::TcpListener::bind(addr).await
    } else {
        server.bind().await
    } {
        Ok(listener) => listener,
        Err(err) => {
            health.mark_unhealthy();
            health_task.abort();
            tracing::error!(
                service = "omninode",
                error = %err,
                "Erro ao abrir listener TCP do OmniNode"
            );
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };

    let local_addr = listener.local_addr().ok();
    tracing::info!(
        service = "omninode",
        listen = ?local_addr,
        storage_path = %storage_path.display(),
        "Servidor OmniNode inicializado com SQLite WAL"
    );

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let health_for_shutdown = health.clone();
    tokio::spawn(async move {
        arkhe_telemetry::shutdown_signal().await;
        health_for_shutdown.mark_unhealthy();
        let _ = shutdown_tx.send(());
    });

    let exit_code = if let Err(err) = server
        .serve_until_with_health(listener, shutdown_rx, &health)
        .await
    {
        health.mark_unhealthy();
        tracing::error!(service = "omninode", error = %err, "Erro ao executar servidor OmniNode");
        1
    } else {
        tracing::info!(service = "omninode", "OmniNode encerrado de forma limpa");
        0
    };
    health_task.abort();
    telemetry.shutdown().await;
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}
