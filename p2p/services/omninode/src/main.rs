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

fn parse_allow_volatile_flag() -> Result<bool, String> {
    let mut allow_volatile = false;
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--allow-volatile-state" => allow_volatile = true,
            other => return Err(format!("argumento desconhecido: {other}")),
        }
    }
    Ok(allow_volatile)
}

#[tokio::main]
async fn main() {
    let telemetry = arkhe_telemetry::init("omninode", "info,omninode_service=info")
        .await
        .expect("falha ao inicializar telemetria do OmniNode");

    let allow_volatile = match parse_allow_volatile_flag() {
        Ok(flag) => flag,
        Err(err) => {
            tracing::error!(service = "omninode", error = %err, "Argumento CLI inválido");
            eprintln!("Erro de CLI no OmniNode: {err}");
            telemetry.shutdown().await;
            std::process::exit(2);
        }
    };

    let storage_path: Option<PathBuf> = std::env::var("OMNINODE_STORAGE_PATH")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    let storage = if let Some(ref path) = storage_path {
        match ChunkStorage::open(path) {
            Ok(storage) => storage,
            Err(err) => {
                tracing::error!(
                    service = "omninode",
                    storage_path = %path.display(),
                    error = %err,
                    "Falha ao abrir armazenamento SQLite WAL de chunks do OmniNode"
                );
                eprintln!(
                    "Falha ao abrir armazenamento SQLite WAL de chunks do OmniNode '{}': {err}",
                    path.display()
                );
                telemetry.shutdown().await;
                std::process::exit(1);
            }
        }
    } else if allow_volatile {
        tracing::warn!(
            service = "omninode",
            "Iniciando serviço Arkhe OmniNode em modo volátil explícito (--allow-volatile-state); defina OMNINODE_STORAGE_PATH para persistência durável SQLite WAL"
        );
        ChunkStorage::new()
    } else {
        let msg = "Inicialização bloqueada (fail-closed): defina OMNINODE_STORAGE_PATH para persistência durável SQLite WAL ou passe --allow-volatile-state explicitamente para autorizar execução volátil.";
        tracing::error!(service = "omninode", "{msg}");
        eprintln!("{msg}");
        telemetry.shutdown().await;
        std::process::exit(1);
    };

    let port: u16 = std::env::var("OMNINODE_PORT")
        .unwrap_or_else(|_| "9001".into())
        .parse()
        .expect("OMNINODE_PORT deve ser um número de porta u16 válido");

    let bind_addr: Option<SocketAddr> = std::env::var("OMNINODE_BIND_ADDR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|v| {
            v.parse()
                .expect("OMNINODE_BIND_ADDR deve ser um SocketAddr válido")
        });

    let health_addr: SocketAddr = std::env::var("OMNINODE_HEALTH_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:9002".into())
        .parse()
        .expect("OMNINODE_HEALTH_ADDR deve ser um SocketAddr de loopback válido");

    let listen_addr: Multiaddr = if let Ok(raw) = std::env::var("OMNINODE_LISTEN_ADDR") {
        raw.parse()
            .expect("OMNINODE_LISTEN_ADDR deve ser um Multiaddr libp2p válido")
    } else if let Some(addr) = bind_addr {
        let multiaddr_str = match addr.ip() {
            std::net::IpAddr::V4(ip) => format!("/ip4/{ip}/tcp/{}", addr.port()),
            std::net::IpAddr::V6(ip) => format!("/ip6/{ip}/tcp/{}", addr.port()),
        };
        multiaddr_str
            .parse()
            .expect("OMNINODE_BIND_ADDR convertido deve ser um Multiaddr libp2p válido")
    } else {
        format!("/ip4/127.0.0.1/tcp/{port}")
            .parse()
            .expect("endereço padrão deve ser um Multiaddr libp2p válido")
    };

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

    let server = OmniNodeServer::new(storage, listen_addr.clone(), identity, admission_policy);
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

    tracing::info!(
        service = "omninode",
        peer_id = %server.peer_id(),
        listen_addr = %listen_addr,
        storage_path = ?storage_path,
        "Servidor OmniNode libp2p inicializado com identidade persistente"
    );

    let exit_code = if let Err(err) = server
        .run_with_shutdown(&health, arkhe_telemetry::shutdown_signal())
        .await
    {
        health.mark_unhealthy();
        tracing::error!(service = "omninode", error = %err, "Erro ao executar servidor OmniNode");
        1
    } else {
        tracing::info!(
            service = "omninode",
            "Sinal de encerramento recebido; finalizando OmniNode com segurança"
        );
        0
    };
    health_task.abort();
    telemetry.shutdown().await;
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}
