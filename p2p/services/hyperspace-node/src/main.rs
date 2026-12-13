use hyperspace_node_service::consensus::MysticetiConsensusEngine;
use hyperspace_node_service::health::{spawn_loopback_health_server, HyperspaceHealthState};
use std::net::SocketAddr;

#[tokio::main]
async fn main() {
    let telemetry = arkhe_telemetry::init("hyperspace-node", "info,hyperspace_node_service=info")
        .await
        .expect("falha ao inicializar telemetria do Hyperspace Node");
    let _ = arkhe_observability::prometheus_handle();
    metrics::describe_histogram!(
        "hyperspace_message_duration_seconds",
        "Latência de processamento de mensagens P2P do Hyperspace Node em segundos."
    );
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

    let health_state = HyperspaceHealthState::new(false);
    let _health_task = match spawn_loopback_health_server(health_addr, health_state.clone()).await {
        Ok((addr, handle)) => {
            tracing::info!(
                service = "hyperspace-node",
                health_addr = %addr,
                "Hyperspace HTTP probes listening on /healthz and /readyz"
            );
            Some(handle)
        }
        Err(err) => {
            tracing::error!(
                service = "hyperspace-node",
                health_addr = %health_addr,
                error = %err,
                "Hyperspace health probe error"
            );
            std::process::exit(1);
        }
    };

    let metrics_addr: SocketAddr = std::env::var("HYPERSPACE_METRICS_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:9102".into())
        .parse()
        .expect("HYPERSPACE_METRICS_ADDR must be a valid SocketAddr");
    if let Err(err) =
        arkhe_observability::spawn_metrics_http_server(metrics_addr, "hyperspace-node").await
    {
        tracing::error!(
            service = "hyperspace-node",
            error = %err,
            "Erro ao iniciar endpoint /metrics do Hyperspace Node"
        );
    }

    let engine = MysticetiConsensusEngine::new(node_id.clone());
    health_state.set_ready(true);
    tracing::info!(
        service = "hyperspace-node",
        node_id = %node_id,
        %bind_addr,
        "Motor de consenso Mysticeti DAG inicializado"
    );
    let exit_code = match engine.start(bind_addr).await {
        Ok(()) => 0,
        Err(err) => {
            health_state.set_ready(false);
            tracing::error!(service = "hyperspace-node", error = %err, "Hyperspace node error");
            1
        }
    };
    arkhe_telemetry::shutdown(telemetry).await;
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}
