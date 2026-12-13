use omninode_service::health::{spawn_loopback_health_server, OmniNodeHealthState};
use omninode_service::server::OmniNodeServer;
use omninode_service::storage::ChunkStorage;
use std::net::SocketAddr;

#[tokio::main]
async fn main() {
    println!("Iniciando serviço Arkhe OmniNode...");
    let health_addr: SocketAddr = std::env::var("OMNINODE_HEALTH_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:9002".into())
        .parse()
        .expect("OMNINODE_HEALTH_ADDR must be a valid SocketAddr");
    let health_state = OmniNodeHealthState::new(false);
    let _health_task = match spawn_loopback_health_server(health_addr, health_state.clone()).await {
        Ok((addr, handle)) => {
            println!("Sondas HTTP OmniNode em http://{addr}/healthz e /readyz");
            Some(handle)
        }
        Err(err) => {
            eprintln!("Erro ao iniciar servidor de sondas OmniNode em {health_addr}: {err}");
            std::process::exit(1);
        }
    };

    let storage = ChunkStorage::new();
    let server = OmniNodeServer::new(storage, 9001);
    health_state.set_ready(true);
    println!("Servidor OmniNode inicializado na porta 9001");
    if let Err(err) = server.run().await {
        health_state.set_ready(false);
        eprintln!("Erro ao executar servidor OmniNode: {err}");
        std::process::exit(1);
    }
}
