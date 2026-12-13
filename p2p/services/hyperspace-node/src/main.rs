use hyperspace_node_service::consensus::MysticetiConsensusEngine;
use hyperspace_node_service::health::{spawn_loopback_health_server, HyperspaceHealthState};
use std::net::SocketAddr;

#[tokio::main]
async fn main() {
    println!("Starting Arkhe Hyperspace Node Service...");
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

    let health_state = HyperspaceHealthState::new(false);
    let _health_task = match spawn_loopback_health_server(health_addr, health_state.clone()).await {
        Ok((addr, handle)) => {
            println!("Hyperspace HTTP probes listening on http://{addr}/healthz and /readyz");
            Some(handle)
        }
        Err(err) => {
            eprintln!("Hyperspace health probe error on {health_addr}: {err}");
            std::process::exit(1);
        }
    };

    let engine = MysticetiConsensusEngine::new(node_id);
    health_state.set_ready(true);
    println!("Hyperspace Mysticeti DAG consensus engine initialized");
    if let Err(err) = engine.start(bind_addr).await {
        health_state.set_ready(false);
        eprintln!("Hyperspace node error: {err}");
        std::process::exit(1);
    }
}
