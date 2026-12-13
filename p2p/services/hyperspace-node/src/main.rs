use arkhe_health::{HealthRegistry, SyncHealthCheck};
use hyperspace_node_service::consensus::MysticetiConsensusEngine;
use std::net::SocketAddr;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

#[tokio::main]
async fn main() {
    println!("Starting Arkhe Hyperspace Node Service...");
    let node_id = std::env::var("HYPERSPACE_NODE_ID").unwrap_or_else(|_| "node_hyperspace_1".into());
    let bind_addr: SocketAddr = std::env::var("HYPERSPACE_BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:9100".into())
        .parse()
        .expect("HYPERSPACE_BIND_ADDR must be a valid SocketAddr");

    let engine = MysticetiConsensusEngine::new(node_id);
    let consensus_ready = Arc::new(AtomicBool::new(true));

    let health_addr_raw =
        std::env::var("HYPERSPACE_HEALTH_ADDR").unwrap_or_else(|_| "127.0.0.1:9191".into());
    if !health_addr_raw.is_empty() && !health_addr_raw.eq_ignore_ascii_case("disabled") {
        let health_addr: SocketAddr = health_addr_raw
            .parse()
            .expect("HYPERSPACE_HEALTH_ADDR deve ser um SocketAddr válido");
        let ready_flag = Arc::clone(&consensus_ready);
        let registry = HealthRegistry::new("hyperspace-node-service").with_check(
            SyncHealthCheck::new("mysticeti_consensus", move || {
                ready_flag.load(Ordering::Acquire)
            }),
        );
        match arkhe_health::axum::spawn_loopback_server(health_addr, registry).await {
            Ok((bound_addr, _handle)) => {
                println!(
                    "Sondas /healthz e /readyz do Hyperspace ativas em http://{bound_addr}"
                );
            }
            Err(err) => {
                eprintln!("Erro ao iniciar servidor de saúde loopback do Hyperspace: {err}");
                std::process::exit(1);
            }
        }
    }

    println!("Hyperspace Mysticeti DAG consensus engine initialized");
    if let Err(err) = engine.start(bind_addr).await {
        consensus_ready.store(false, Ordering::Release);
        eprintln!("Hyperspace node error: {err}");
        std::process::exit(1);
    }
}
