use arkhe_p2p_guard::StakeAdmissionConfig;
use omninode_service::admission::ReputationStakeAdmissionPolicy;
use omninode_service::health::{spawn_loopback_health_server, OmniNodeHealthMonitor};
use omninode_service::libp2p_transport::load_or_create_persistent_keypair;
use omninode_service::server::OmniNodeServer;
use omninode_service::storage::ChunkStorage;
use omninode_service::Multiaddr;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

#[tokio::main]
async fn main() {
    let telemetry = arkhe_telemetry::init("omninode", "info,omninode_service=info")
        .await
        .expect("falha ao inicializar telemetria do OmniNode");
    tracing::info!(service = "omninode", "Iniciando serviço Arkhe OmniNode");

    let health_addr: SocketAddr = std::env::var("OMNINODE_HEALTH_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:9002".into())
        .parse()
        .expect("OMNINODE_HEALTH_ADDR deve ser um SocketAddr de loopback válido");

    let listen_addr: Multiaddr = std::env::var("OMNINODE_LISTEN_ADDR")
        .unwrap_or_else(|_| "/ip4/127.0.0.1/tcp/9001".into())
        .parse()
        .expect("OMNINODE_LISTEN_ADDR deve ser um Multiaddr libp2p válido");

    let identity_path = PathBuf::from(
        std::env::var("OMNINODE_IDENTITY_KEY_PATH")
            .unwrap_or_else(|_| "./omninode-identity.key".into()),
    );
    let identity = match load_or_create_persistent_keypair(&identity_path) {
        Ok(kp) => kp,
        Err(err) => {
            tracing::error!(
                service = "omninode",
                path = %identity_path.display(),
                error = %err,
                "Falha ao carregar ou persistir identidade libp2p do OmniNode"
            );
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };

    // Política fail-closed por padrão: recusa pares até o carregamento de um snapshot verificado.
    let admission_policy = Arc::new(ReputationStakeAdmissionPolicy::empty(
        StakeAdmissionConfig::default(),
    ));

    let storage = ChunkStorage::new();
    let server = OmniNodeServer::new(storage, listen_addr.clone(), identity, admission_policy);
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
        peer_id = %server.peer_id(),
        listen_addr = %listen_addr,
        "Servidor OmniNode libp2p inicializado com identidade persistente"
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
