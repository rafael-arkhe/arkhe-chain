use arkhe_p2p_health::P2pHealthBootstrap;
use hyperspace_node_service::consensus::MysticetiConsensusEngine;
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
        .expect("HYPERSPACE_BIND_ADDR deve ser um SocketAddr válido");
    let health_addr: SocketAddr = std::env::var("HYPERSPACE_HEALTH_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:9101".into())
        .parse()
        .expect("HYPERSPACE_HEALTH_ADDR deve ser um SocketAddr válido");
    let metrics_addr: SocketAddr = std::env::var("HYPERSPACE_METRICS_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:9102".into())
        .parse()
        .expect("HYPERSPACE_METRICS_ADDR deve ser um SocketAddr válido");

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

    let health = match engine
        .register_health_checks(P2pHealthBootstrap::new("hyperspace-node"))
        .spawn(health_addr)
        .await
    {
        Ok(handle) => {
            tracing::info!(
                service = "hyperspace-node",
                health_addr = %handle.health_addr(),
                "Sondas HTTP do Hyperspace Node escutando em loopback (/healthz e /readyz)"
            );
            handle
        }
        Err(err) => {
            tracing::error!(
                service = "hyperspace-node",
                health_addr = %health_addr,
                error = %err,
                "Erro ao iniciar servidor de saúde em loopback do Hyperspace Node"
            );
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };

    let (local_addr, accept_handle) = match engine
        .bind_and_serve_with_heartbeat(bind_addr, Some(health.heartbeat()))
        .await
    {
        Ok(pair) => pair,
        Err(err) => {
            health.mark_unhealthy();
            tracing::error!(
                service = "hyperspace-node",
                %bind_addr,
                error = %err,
                "Erro ao vincular listener TCP do Hyperspace Node"
            );
            telemetry.shutdown().await;
            std::process::exit(1);
        }
    };

    health.set_listener_addr(local_addr);
    health.beat();
    tracing::info!(
        service = "hyperspace-node",
        node_id = %node_id,
        local_addr = %local_addr,
        "Motor de consenso Mysticeti DAG escutando e pronto para sondas ativas"
    );

    if let Err(err) = accept_handle.await {
        tracing::error!(
            service = "hyperspace-node",
            error = %err,
            "Tarefa do loop de aceite do Hyperspace Node encerrada com erro"
        );
        health.clear_listener_addr();
        health.mark_unhealthy();
        telemetry.shutdown().await;
        std::process::exit(1);
    }

    health.clear_listener_addr();
    health.mark_unhealthy();
    telemetry.shutdown().await;
}
