use omninode_service::health::{spawn_loopback_health_server, OmniNodeHealthMonitor};
use omninode_service::server::OmniNodeServer;
use omninode_service::storage::ChunkStorage;
use std::net::SocketAddr;
use std::path::PathBuf;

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
        .expect("OMNINODE_HEALTH_ADDR deve ser um SocketAddr válido");

    let server = OmniNodeServer::new(storage, port);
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
        storage_path = ?storage_path,
        "Servidor OmniNode inicializado"
    );

    let exit_code = if let Err(err) = server
        .serve_with_health_and_shutdown(listener, arkhe_telemetry::shutdown_signal(), &health)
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
