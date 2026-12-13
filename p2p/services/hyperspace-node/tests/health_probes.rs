use arkhe_p2p_health::P2pHealthBootstrap;
use ed25519_dalek::SigningKey;
use hyperspace_node_service::consensus::MysticetiConsensusEngine;
use hyperspace_node_service::p2p::{
    send_authenticated_request, HyperspaceMessage, HyperspaceResponse,
};
use rand::rngs::OsRng;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn http_get_json(addr: SocketAddr, path: &str) -> (u16, serde_json::Value) {
    let mut stream = TcpStream::connect(addr).await.expect("connect health");
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.expect("write req");
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await.expect("read resp");
    let (head, body) = raw.split_once("\r\n\r\n").expect("split http response");
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let json: serde_json::Value = serde_json::from_str(body.trim()).expect("parse json");
    (status, json)
}

#[tokio::test]
async fn hyperspace_readyz_reflects_listener_lifecycle_and_preserves_acl_and_worker_pool() {
    let engine = MysticetiConsensusEngine::new("node-health-test".into());

    let health = engine
        .register_health_checks(P2pHealthBootstrap::new("hyperspace-node"))
        .with_tcp_cache_ttl(Duration::from_millis(50))
        .with_heartbeat_max_age(Duration::from_secs(5))
        .spawn("127.0.0.1:0".parse().unwrap())
        .await
        .expect("spawn loopback health server");

    // 1. /healthz responde 200; /readyz retorna 503 antes de vincular o listener.
    let (status, body) = http_get_json(health.health_addr(), "/healthz").await;
    assert_eq!(status, 200);
    assert_eq!(body["alive"], true);

    let (status, body) = http_get_json(health.health_addr(), "/readyz").await;
    assert_eq!(status, 503);
    assert_eq!(body["ready"], false);
    assert_eq!(body["components"]["tcp_listener"], "unavailable");
    assert_eq!(body["components"]["accept_loop_heartbeat"], "unavailable");
    assert_eq!(body["components"]["mysticeti_dag"], "ready");
    assert_eq!(body["components"]["afir_replay_guard"], "ready");
    assert_eq!(body["components"]["peer_state"], "ready");

    // 2. Vincula e serve com heartbeat -> /readyz retorna 200.
    let (local_addr, accept_handle) = engine
        .bind_and_serve_with_heartbeat("127.0.0.1:0".parse().unwrap(), Some(health.heartbeat()))
        .await
        .expect("bind and serve hyperspace");

    health.set_listener_addr(local_addr);
    health.beat();

    let (status, body) = http_get_json(health.health_addr(), "/readyz").await;
    assert_eq!(status, 200);
    assert_eq!(body["ready"], true);
    assert_eq!(body["components"]["tcp_listener"], "ready");
    assert_eq!(body["components"]["accept_loop_heartbeat"], "ready");
    assert_eq!(body["components"]["mysticeti_dag"], "ready");
    assert_eq!(body["components"]["afir_replay_guard"], "ready");
    assert_eq!(body["components"]["peer_state"], "ready");

    // 3. Repetidas chamadas sequenciais e concorrentes a /readyz não esgotam o BoundedWorkerPool
    // nem acionam AfirReplayGuard / TokenBucketRateLimiter.
    let health_addr = health.health_addr();
    let mut probe_tasks = Vec::new();
    for _ in 0..30 {
        probe_tasks.push(tokio::spawn(async move {
            let (status, body) = http_get_json(health_addr, "/readyz").await;
            assert_eq!(status, 200);
            assert_eq!(body["ready"], true);
        }));
    }
    for task in probe_tasks {
        task.await.expect("concurrent probe join");
    }

    // Força expiração do cache algumas vezes para exercitar múltiplos handshakes TCP vazios.
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_millis(60)).await;
        let (status, body) = http_get_json(health_addr, "/readyz").await;
        assert_eq!(status, 200);
        assert_eq!(body["ready"], true);
    }

    // Aguarda breve drenagem das conexões vazias no pool de workers.
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(
        engine.worker_pool_available_permits(),
        engine.worker_pool_max_concurrency(),
        "sondas TCP ativas não devem reter nem esgotar permissões do BoundedWorkerPool"
    );
    assert_eq!(
        engine.replay_snapshot().tracked_entries,
        0,
        "sondas TCP vazias não devem registrar entradas no AfirReplayGuard"
    );

    // 4. Regras fail-closed de SubmitterAcl permanecem intactas após as sondas ativas.
    let rogue_key = SigningKey::generate(&mut OsRng);
    let rogue_resp: HyperspaceResponse = send_authenticated_request(
        local_addr,
        Some(engine.public_key_bytes()),
        "rogue-client",
        &rogue_key,
        &HyperspaceMessage::QueryStatus,
    )
    .await
    .expect("rogue query status");
    assert!(matches!(rogue_resp, HyperspaceResponse::Rejected { .. }));

    let allowed_key = SigningKey::generate(&mut OsRng);
    engine.allow_client(allowed_key.verifying_key().to_bytes());
    let ok_resp: HyperspaceResponse = send_authenticated_request(
        local_addr,
        Some(engine.public_key_bytes()),
        "allowed-client",
        &allowed_key,
        &HyperspaceMessage::QueryStatus,
    )
    .await
    .expect("allowed query status");
    assert!(matches!(ok_resp, HyperspaceResponse::Status { .. }));

    // 5. Fechar o listener faz /readyz retornar HTTP 503 após expiração do cache.
    accept_handle.abort();
    let _ = accept_handle.await;
    tokio::time::sleep(Duration::from_millis(70)).await;

    let (status, body) = http_get_json(health_addr, "/readyz").await;
    assert_eq!(status, 503);
    assert_eq!(body["ready"], false);
    assert_eq!(body["components"]["tcp_listener"], "unavailable");
}
