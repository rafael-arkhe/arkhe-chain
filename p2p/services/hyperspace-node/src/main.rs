use hyperspace_node_service::consensus::MysticetiConsensusEngine;
use std::net::SocketAddr;

#[tokio::main]
async fn main() {
    let telemetry = arkhe_telemetry::init(
        "hyperspace-node",
        "info,hyperspace_node=info,hyperspace_node_service=info",
    )
    .await
    .expect("falha ao inicializar telemetria");
    tracing::info!("starting Arkhe Hyperspace Node Service");
    let node_id =
        std::env::var("HYPERSPACE_NODE_ID").unwrap_or_else(|_| "node_hyperspace_1".into());
    let bind_addr: SocketAddr = std::env::var("HYPERSPACE_BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:9100".into())
        .parse()
        .expect("HYPERSPACE_BIND_ADDR must be a valid SocketAddr");

    let engine = MysticetiConsensusEngine::new(node_id.clone());
    tracing::info!(%node_id, %bind_addr, "Hyperspace Mysticeti DAG consensus engine initialized");
    let mut exit_code = 0;
    tokio::select! {
        _ = arkhe_telemetry::shutdown_signal() => {
            tracing::info!("Hyperspace node shutting down on signal");
        }
        res = engine.start(bind_addr) => {
            if let Err(err) = res {
                tracing::error!(error = %err, "Hyperspace node error");
                exit_code = 1;
            }
        }
    }
    telemetry.shutdown().await;
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}
