use hyperspace_node_service::consensus::MysticetiConsensusEngine;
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

    let engine = MysticetiConsensusEngine::new(node_id.clone());
    tracing::info!(
        service = "hyperspace-node",
        node_id = %node_id,
        %bind_addr,
        "Motor de consenso Mysticeti DAG inicializado"
    );
    let exit_code = match engine.start(bind_addr).await {
        Ok(()) => 0,
        Err(err) => {
            tracing::error!(service = "hyperspace-node", error = %err, "Erro no nó Hyperspace");
            1
        }
    };
    arkhe_telemetry::shutdown(telemetry).await;
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}
