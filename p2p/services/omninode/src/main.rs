use omninode_service::server::OmniNodeServer;
use omninode_service::storage::ChunkStorage;
use std::net::SocketAddr;

#[tokio::main]
async fn main() {
    println!("Iniciando serviço Arkhe OmniNode...");
    let metrics_addr: SocketAddr = std::env::var("OMNINODE_METRICS_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:9101".into())
        .parse()
        .expect("OMNINODE_METRICS_ADDR must be a valid SocketAddr");
    if let Err(err) = arkhe_observability::spawn_metrics_http_server(metrics_addr, "omninode").await
    {
        eprintln!("Erro ao iniciar endpoint /metrics do OmniNode: {err}");
    }
    let storage = ChunkStorage::new();
    let server = OmniNodeServer::new(storage, 9001);
    println!("Servidor OmniNode inicializado na porta 9001");
    if let Err(err) = server.run().await {
        eprintln!("Erro ao executar servidor OmniNode: {err}");
        std::process::exit(1);
    }
}
