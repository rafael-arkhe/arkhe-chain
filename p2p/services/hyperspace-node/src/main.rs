use hyperspace_node_service::consensus::MysticetiConsensusEngine;
use hyperspace_node_service::health::{spawn_loopback_health_server, HyperspaceHealthMonitor};
use std::net::SocketAddr;
use std::path::PathBuf;

#[tokio::main]
async fn main() {
    let telemetry = arkhe_telemetry::init("hyperspace-node", "info,hyperspace_node_service=info")
        .await
        .expect("falha ao inicializar telemetria do Hyperspace Node");
    tracing::info!(
        service = "hyperspace-node",
        "Iniciando serviço Arkhe Hyperspace Node"
    );
    let node_id =
        std::env::var("HYPERSPACE_NODE_ID").unwrap_or_else(|_| "node_hyperspace_1".into());
    let bind_addr: SocketAddr = std::env::var("HYPERSPACE_BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:9100".into())
        .parse()
        .expect("HYPERSPACE_BIND_ADDR deve ser um SocketAddr válido");
    let health_addr: SocketAddr = std::env::var("HYPERSPACE_HEALTH_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:9101".into())
        .parse()
        .expect("HYPERSPACE_HEALTH_ADDR deve ser um SocketAddr válido");
    let state_path: PathBuf = std::env::var("HYPERSPACE_STATE_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/var/lib/arkhe/hyperspace_state.db"));

    let engine = match MysticetiConsensusEngine::open(node_id.clone(), &state_path) {
        Ok(engine) => engine,
        Err(err) => {
            tracing::error!(
                service = "hyperspace-node",
                state_path = %state_path.display(),
                error = %err,
                "Falha ao abrir armazenamento SQLite WAL do motor de consenso"
            );
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };
    let health = HyperspaceHealthMonitor::new(&engine);
    let health_task = match spawn_loopback_health_server(health_addr, health.registry()).await {
        Ok((addr, handle)) => {
            tracing::info!(
                service = "hyperspace-node",
                health_addr = %addr,
                "Sondas HTTP e métricas do Hyperspace escutando em /healthz, /readyz e /metrics"
            );
            handle
        }
        Err(err) => {
            tracing::error!(
                service = "hyperspace-node",
                health_addr = %health_addr,
                error = %err,
                "Erro ao iniciar servidor de saúde e métricas do Hyperspace"
            );
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };

    tracing::info!(
        service = "hyperspace-node",
        node_id = %node_id,
        %bind_addr,
        state_path = %state_path.display(),
        "Motor de consenso Mysticeti DAG inicializado com SQLite WAL"
    );
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let health_for_shutdown = health.clone();
    tokio::spawn(async move {
        arkhe_telemetry::shutdown_signal().await;
        health_for_shutdown.mark_unhealthy();
        let _ = shutdown_tx.send(());
    });

    let exit_code = if let Err(err) = engine
        .start_with_health(bind_addr, &health, shutdown_rx)
        .await
    {
        health.mark_unhealthy();
        tracing::error!(service = "hyperspace-node", error = %err, "Erro no nó Hyperspace");
        1
    } else {
        tracing::info!(
            service = "hyperspace-node",
            "Hyperspace Node encerrado de forma limpa"
        );
        0
    };
    health_task.abort();
    telemetry.shutdown().await;
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}
