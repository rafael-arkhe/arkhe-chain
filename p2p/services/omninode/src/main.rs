use arkhe_health::{HealthRegistry, SyncHealthCheck};
use omninode_service::server::OmniNodeServer;
use omninode_service::storage::ChunkStorage;
use std::net::SocketAddr;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .json()
        .flatten_event(true)
        .with_current_span(true)
        .with_span_list(false)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,omninode_service=info".into()),
        )
        .init();

    tracing::info!(service = "omninode", "Iniciando serviço Arkhe OmniNode");
    let storage = ChunkStorage::new();
    let server = OmniNodeServer::new(storage, 9001);
    let ready = Arc::new(AtomicBool::new(true));

    let health_addr_raw =
        std::env::var("OMNINODE_HEALTH_ADDR").unwrap_or_else(|_| "127.0.0.1:9091".into());
    if !health_addr_raw.is_empty() && !health_addr_raw.eq_ignore_ascii_case("disabled") {
        let health_addr: SocketAddr = health_addr_raw
            .parse()
            .expect("OMNINODE_HEALTH_ADDR deve ser um SocketAddr válido");
        let ready_flag = Arc::clone(&ready);
        let registry = HealthRegistry::new("omninode-service")
            .with_check(SyncHealthCheck::new("storage_and_server", move || {
                ready_flag.load(Ordering::Acquire)
            }));
        match arkhe_health::axum::spawn_loopback_server(health_addr, Arc::new(registry)).await {
            Ok((bound_addr, _handle)) => {
                tracing::info!(
                    service = "omninode",
                    health_addr = %bound_addr,
                    "Sondas /healthz e /readyz do OmniNode ativas"
                );
            }
            Err(err) => {
                tracing::error!(
                    service = "omninode",
                    error = %err,
                    "Erro ao iniciar servidor de saúde loopback do OmniNode"
                );
                std::process::exit(1);
            }
        }
    }

    tracing::info!(
        service = "omninode",
        port = 9001,
        "Servidor OmniNode inicializado"
    );
    if let Err(err) = server.run().await {
        ready.store(false, Ordering::Release);
        tracing::error!(service = "omninode", error = %err, "Erro ao executar servidor OmniNode");
        std::process::exit(1);
    }
}
