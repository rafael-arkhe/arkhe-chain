use omninode_service::server::OmniNodeServer;
use omninode_service::storage::ChunkStorage;

#[tokio::main]
async fn main() {
    let telemetry = arkhe_telemetry::init("omninode", "info,omninode=info,omninode_service=info")
        .await
        .expect("falha ao inicializar telemetria");
    tracing::info!("iniciando serviço Arkhe OmniNode");
    let storage = ChunkStorage::new();
    let server = OmniNodeServer::new(storage, 9001);
    tracing::info!(port = 9001, "servidor OmniNode inicializado");
    let mut exit_code = 0;
    tokio::select! {
        _ = arkhe_telemetry::shutdown_signal() => {
            tracing::info!("servidor OmniNode encerrando por sinal");
        }
        res = server.run() => {
            if let Err(err) = res {
                tracing::error!(error = %err, "erro ao executar servidor OmniNode");
                exit_code = 1;
            }
        }
    }
    telemetry.shutdown().await;
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}
