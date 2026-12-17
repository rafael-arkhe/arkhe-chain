use hyperspace_node_service::consensus::MysticetiConsensusEngine;
use hyperspace_node_service::health::{spawn_loopback_health_server, HyperspaceHealthMonitor};
use std::net::SocketAddr;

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
        .expect("HYPERSPACE_BIND_ADDR must be a valid SocketAddr");
    let health_addr: SocketAddr = std::env::var("HYPERSPACE_HEALTH_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:9101".into())
        .parse()
        .expect("HYPERSPACE_HEALTH_ADDR must be a valid SocketAddr");

    let engine = MysticetiConsensusEngine::new(node_id.clone());
    let health = HyperspaceHealthMonitor::new(&engine);
    let _health_task = match spawn_loopback_health_server(health_addr, health.registry()).await {
        Ok((addr, handle)) => {
            tracing::info!(
                service = "hyperspace-node",
                health_addr = %addr,
                "Hyperspace HTTP probes listening on /healthz and /readyz"
            );
            handle
        }
        Err(err) => {
            tracing::error!(
                service = "hyperspace-node",
                health_addr = %health_addr,
                error = %err,
                "Hyperspace health probe error"
            );
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };

    tracing::info!(
        service = "hyperspace-node",
        node_id = %node_id,
        %bind_addr,
        "Motor de consenso Mysticeti DAG inicializado"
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
        tracing::error!(service = "hyperspace-node", error = %err, "Hyperspace node error");
        1
    } else {
        0
    };
    telemetry.shutdown().await;
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}
