use arkhe_p2p_health::P2pHealthBootstrap;
use omninode_service::server::{send_request, OmniNodeRequest, OmniNodeResponse, OmniNodeServer};
use omninode_service::storage::ChunkStorage;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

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
async fn omninode_readyz_reflects_unbound_bound_and_closed_listener_states() {
    let storage = ChunkStorage::new();
    let server = OmniNodeServer::new(storage, 0);

    let health = server
        .register_health_checks(P2pHealthBootstrap::new("omninode"))
        .with_tcp_cache_ttl(Duration::ZERO)
        .with_heartbeat_max_age(Duration::from_secs(5))
        .spawn("127.0.0.1:0".parse().unwrap())
        .await
        .expect("spawn loopback health server");

    // 1. /healthz responde 200; /readyz retorna 503 enquanto o listener não está vinculado.
    let (status, body) = http_get_json(health.health_addr(), "/healthz").await;
    assert_eq!(status, 200);
    assert_eq!(body["alive"], true);

    let (status, body) = http_get_json(health.health_addr(), "/readyz").await;
    assert_eq!(status, 503);
    assert_eq!(body["ready"], false);
    assert_eq!(body["components"]["tcp_listener"], "unavailable");
    assert_eq!(body["components"]["accept_loop_heartbeat"], "unavailable");
    assert_eq!(body["components"]["chunk_storage"], "ready");
    assert_eq!(body["components"]["semantic_inference_router"], "ready");

    // 2. Vincula o listener real e inicia o loop de aceite com heartbeat -> /readyz retorna 200.
    let listener = server.bind_loopback().await.expect("bind loopback");
    let local_addr = listener.local_addr().expect("local addr");
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let heartbeat = health.heartbeat();
    let server_task = tokio::spawn({
        let server = server.clone();
        async move {
            server
                .serve_until_with_heartbeat(listener, shutdown_rx, Some(heartbeat))
                .await
        }
    });

    health.set_listener_addr(local_addr);
    health.beat();

    let (status, body) = http_get_json(health.health_addr(), "/readyz").await;
    assert_eq!(status, 200);
    assert_eq!(body["ready"], true);
    assert_eq!(body["components"]["tcp_listener"], "ready");
    assert_eq!(body["components"]["accept_loop_heartbeat"], "ready");
    assert_eq!(body["components"]["chunk_storage"], "ready");
    assert_eq!(body["components"]["semantic_inference_router"], "ready");

    // 3. Sondas repetidas não alteram a InferenceChain nem degradam requisições normais.
    for _ in 0..15 {
        let (status, body) = http_get_json(health.health_addr(), "/readyz").await;
        assert_eq!(status, 200);
        assert_eq!(body["ready"], true);
    }

    let chain_resp = send_request(local_addr, &OmniNodeRequest::ChainStatus)
        .await
        .expect("chain status request");
    match chain_resp {
        OmniNodeResponse::ChainStatus { chain_len, .. } => assert_eq!(chain_len, 0),
        other => panic!("esperado ChainStatus, obtido {other:?}"),
    }

    // 4. Encerrar o servidor fecha o listener e marca heartbeat indisponível -> /readyz retorna 503.
    let _ = shutdown_tx.send(());
    server_task
        .await
        .expect("server join")
        .expect("clean shutdown");

    let (status, body) = http_get_json(health.health_addr(), "/readyz").await;
    assert_eq!(status, 503);
    assert_eq!(body["ready"], false);
    assert_eq!(body["components"]["tcp_listener"], "unavailable");
    assert_eq!(body["components"]["accept_loop_heartbeat"], "unavailable");
}
