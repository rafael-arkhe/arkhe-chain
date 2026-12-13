use hyperspace_node_service::consensus::MysticetiConsensusEngine;
use std::net::SocketAddr;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .json()
        .flatten_event(true)
        .with_current_span(true)
        .with_span_list(false)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,hyperspace_node_service=info".into()),
        )
        .init();

    tracing::info!(
        service = "hyperspace-node",
        "Starting Arkhe Hyperspace Node Service"
    );
    let node_id =
        std::env::var("HYPERSPACE_NODE_ID").unwrap_or_else(|_| "node_hyperspace_1".into());
    let bind_addr: SocketAddr = std::env::var("HYPERSPACE_BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:9100".into())
        .parse()
        .expect("HYPERSPACE_BIND_ADDR must be a valid SocketAddr");

    let metrics_addr: SocketAddr = std::env::var("HYPERSPACE_METRICS_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:9102".into())
        .parse()
        .expect("HYPERSPACE_METRICS_ADDR must be a valid SocketAddr");
    if let Err(err) =
        arkhe_observability::spawn_metrics_http_server(metrics_addr, "hyperspace-node").await
    {
        eprintln!("Hyperspace metrics listener error: {err}");
    }

    let engine = MysticetiConsensusEngine::new(node_id);
    tracing::info!(
        service = "hyperspace-node",
        bind_addr = %bind_addr,
        "Hyperspace Mysticeti DAG consensus engine initialized"
    );
    if let Err(err) = engine.start(bind_addr).await {
        tracing::error!(service = "hyperspace-node", error = %err, "Hyperspace node error");
        std::process::exit(1);
    }
}
