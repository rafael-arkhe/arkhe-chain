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

    let health_addr: SocketAddr = std::env::var("OMNINODE_HEALTH_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:9002".into())
        .parse()
        .expect("OMNINODE_HEALTH_ADDR must be a valid SocketAddr");

    let storage = ChunkStorage::new();
    let server = OmniNodeServer::new(storage, 9001);
    if let Ok(raw_clients) = std::env::var("OMNINODE_ALLOWED_CLIENTS") {
        for entry in raw_clients
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            match hex::decode(entry)
                .ok()
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            {
                Some(pubkey) => server.allow_client(pubkey),
                None => tracing::warn!(
                    service = "omninode",
                    entry,
                    "Ignorando chave pública inválida em OMNINODE_ALLOWED_CLIENTS"
                ),
            }
        }
    }
    if server.submitter_acl().is_empty() {
        tracing::warn!(
            service = "omninode",
            "SubmitterAcl do OmniNode está vazia (fail-closed): todas as requisições TCP remotas serão rejeitadas até configurar OMNINODE_ALLOWED_CLIENTS"
        );
    }
    let health = OmniNodeHealthMonitor::new(&server);

    let _health_task = match spawn_loopback_health_server(health_addr, health.registry()).await {
        Ok((addr, handle)) => {
            tracing::info!(
                service = "omninode",
                health_addr = %addr,
                "Sondas HTTP do OmniNode escutando em /healthz e /readyz"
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
        port = 9001,
        "Servidor OmniNode inicializado"
    );
    let exit_code = if let Err(err) = server.run_with_health(&health).await {
        health.mark_unhealthy();
        tracing::error!(service = "omninode", error = %err, "Erro ao executar servidor OmniNode");
        1
    } else {
        0
    };
    telemetry.shutdown().await;
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}
