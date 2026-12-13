use arkhe_health::{HealthRegistry, SyncHealthCheck};
use hyperspace_node_service::consensus::MysticetiConsensusEngine;
use std::net::SocketAddr;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

#[tokio::main]
async fn main() {
    let _telemetry = arkhe_telemetry::init("hyperspace-node", "info,hyperspace_node_service=info")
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

    let consensus_ready = Arc::new(AtomicBool::new(false));
    let health_addr_raw =
        std::env::var("HYPERSPACE_HEALTH_ADDR").unwrap_or_else(|_| "127.0.0.1:9191".into());
    let _health_task =
        if !health_addr_raw.is_empty() && !health_addr_raw.eq_ignore_ascii_case("disabled") {
            let health_addr: SocketAddr = health_addr_raw
                .parse()
                .expect("HYPERSPACE_HEALTH_ADDR deve ser um SocketAddr válido");
            let ready_flag = Arc::clone(&consensus_ready);
            let registry =
                HealthRegistry::new("hyperspace-node-service")
                    .with_check(SyncHealthCheck::new("mysticeti_consensus", move || {
                        ready_flag.load(Ordering::Acquire)
                    }));
            match arkhe_health::axum::spawn_loopback_server(health_addr, Arc::new(registry)).await {
                Ok((bound_addr, handle)) => {
                    tracing::info!(
                        service = "hyperspace-node",
                        health_addr = %bound_addr,
                        "Sondas /healthz e /readyz do Hyperspace ativas"
                    );
                    Some(handle)
                }
                Err(err) => {
                    tracing::error!(
                        service = "hyperspace-node",
                        error = %err,
                        "Erro ao iniciar servidor de saúde loopback do Hyperspace"
                    );
                    std::process::exit(1);
                }
            }
        } else {
            None
        };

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
    consensus_ready.store(true, Ordering::Release);
    tracing::info!(
        service = "hyperspace-node",
        node_id = %node_id,
        %bind_addr,
        "Motor de consenso Mysticeti DAG inicializado"
    );
    if let Err(err) = engine.start(bind_addr).await {
        consensus_ready.store(false, Ordering::Release);
        tracing::error!(service = "hyperspace-node", error = %err, "Hyperspace node error");
        std::process::exit(1);
    }
}
