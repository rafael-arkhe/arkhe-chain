use arkhe_core::Digest32;
use ed25519_dalek::SigningKey;
use hyperspace_node_service::consensus::{ConsensusAdmissionError, MysticetiConsensusEngine};
use hyperspace_node_service::health::{spawn_loopback_health_server, HyperspaceHealthMonitor};
use hyperspace_node_service::p2p::{sign_frame, HyperspaceMessage, HyperspaceResponse};
use rand::rngs::OsRng;
use std::net::{SocketAddr, TcpListener};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn reserve_loopback_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback port");
    listener.local_addr().expect("local addr")
}

async fn http_get(addr: SocketAddr, path: &str) -> std::io::Result<(u16, String)> {
    let mut stream = TcpStream::connect(addr).await?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await?;
    let Some((head, body)) = raw.split_once("\r\n\r\n") else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "resposta HTTP incompleta",
        ));
    };
    let status: u16 = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "status HTTP inválido")
        })?;
    Ok((status, body.to_string()))
}

async fn wait_for_ready(addr: SocketAddr, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok((200, _)) = http_get(addr, "/readyz").await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("hyperspace-node não ficou pronto em /readyz dentro de {timeout:?}");
}

#[cfg(unix)]
fn send_sigterm(pid: u32) {
    let status = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .expect("falha ao enviar SIGTERM");
    assert!(status.success(), "kill -TERM falhou com {status}");
}

#[tokio::test]
async fn hyperspace_returns_error_on_poisoned_mutex_and_exits_on_sigterm() {
    // 1. Envenenamento do mutex do DAG não deve causar panic e deve marcar /readyz como 503.
    let engine = MysticetiConsensusEngine::new("node-poison-test".into());
    let client_sk = SigningKey::generate(&mut OsRng);
    engine.allow_client(client_sk.verifying_key().to_bytes());

    let monitor = HyperspaceHealthMonitor::new(&engine);
    let (probe_addr, probe_handle) =
        spawn_loopback_health_server("127.0.0.1:0".parse().unwrap(), monitor.registry())
            .await
            .expect("iniciar servidor de saúde");
    monitor.set_listener_ready(true);
    monitor.beat();

    let (ready_status, _) = http_get(probe_addr, "/readyz").await.unwrap();
    assert_eq!(ready_status, 200);

    let dag_arc = Arc::clone(&engine.dag);
    let _ = std::thread::spawn(move || {
        let _guard = dag_arc.lock().unwrap();
        panic!("envenenamento intencional do DAG");
    })
    .join();

    assert!(matches!(
        engine.current_round(),
        Err(ConsensusAdmissionError::LockPoisoned("dag"))
    ));
    assert!(matches!(
        engine.is_block_finalized(&Digest32::ZERO),
        Err(ConsensusAdmissionError::LockPoisoned("dag"))
    ));

    let payload = serde_json::to_vec(&HyperspaceMessage::QueryStatus).unwrap();
    let frame = sign_frame("client-1", &client_sk, payload, 1_770_000_000);
    let resp = engine
        .process_authenticated_frame(&frame, 1_770_000_000)
        .await;
    match resp {
        HyperspaceResponse::Rejected { reason } => {
            assert!(
                reason.contains("envenenado"),
                "motivo deveria indicar mutex envenenado, obtido: {reason}"
            );
        }
        other => panic!("esperado Rejected para mutex envenenado, obtido: {other:?}"),
    }

    let (unhealthy_status, unhealthy_body) = http_get(probe_addr, "/readyz").await.unwrap();
    assert_eq!(unhealthy_status, 503);
    let json: serde_json::Value = serde_json::from_str(unhealthy_body.trim()).unwrap();
    assert_eq!(json["ready"], false);
    assert_eq!(json["components"]["dag_state"], "unavailable");

    let (metrics_status, _) = http_get(probe_addr, "/metrics").await.unwrap();
    assert_eq!(metrics_status, 200);
    probe_handle.abort();

    // 2. Binário sem --allow-volatile-state deve falhar fechado.
    let bin = env!("CARGO_BIN_EXE_hyperspace-node-service");
    let denied = Command::new(bin)
        .env("HYPERSPACE_BIND_ADDR", reserve_loopback_addr().to_string())
        .env(
            "HYPERSPACE_HEALTH_ADDR",
            reserve_loopback_addr().to_string(),
        )
        .output()
        .expect("executar hyperspace-node sem flag");
    assert!(
        !denied.status.success(),
        "hyperspace-node deveria recusar inicialização sem --allow-volatile-state"
    );

    // 3. Binário com --allow-volatile-state serve /readyz e /metrics e encerra limpo em SIGTERM.
    let bind_addr = reserve_loopback_addr();
    let health_addr = reserve_loopback_addr();
    let mut child = Command::new(bin)
        .arg("--allow-volatile-state")
        .env("HYPERSPACE_BIND_ADDR", bind_addr.to_string())
        .env("HYPERSPACE_HEALTH_ADDR", health_addr.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("iniciar hyperspace-node com --allow-volatile-state");

    wait_for_ready(health_addr, Duration::from_secs(10)).await;

    let (bin_metrics_status, bin_metrics_body) = http_get(health_addr, "/metrics")
        .await
        .expect("GET /metrics no hyperspace-node");
    assert_eq!(bin_metrics_status, 200);
    assert!(
        bin_metrics_body.contains("arkhe_http_requests_total")
            || bin_metrics_body.contains("# TYPE")
            || bin_metrics_body.contains("http_requests_total"),
        "corpo de /metrics inesperado: {bin_metrics_body}"
    );

    #[cfg(unix)]
    send_sigterm(child.id());

    let deadline = Instant::now() + Duration::from_secs(10);
    let exit_status = loop {
        if let Some(status) = child.try_wait().expect("aguardar saída do hyperspace-node") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("hyperspace-node ignorou SIGTERM e não encerrou em 10s");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(
        exit_status.success(),
        "hyperspace-node deveria encerrar com código 0 em SIGTERM, obtido: {exit_status}"
    );
}
