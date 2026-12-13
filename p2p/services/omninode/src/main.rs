use omninode_service::server::OmniNodeServer;
use omninode_service::storage::ChunkStorage;

#[tokio::main]
async fn main() {
    let telemetry = arkhe_telemetry::init("omninode", "info,omninode_service=info")
        .await
        .expect("falha ao inicializar telemetria do OmniNode");
    tracing::info!("Iniciando serviço Arkhe OmniNode");
    let storage = ChunkStorage::new();
    let server = OmniNodeServer::new(storage, 9001);
    tracing::info!(port = 9001, "Servidor OmniNode inicializado");
    let exit_code = match server.run().await {
        Ok(()) => 0,
        Err(err) => {
            tracing::error!(error = %err, "Erro ao executar servidor OmniNode");
            1
        }
    };
    arkhe_telemetry::shutdown(telemetry).await;
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}
