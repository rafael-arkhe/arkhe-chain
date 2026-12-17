use std::net::{SocketAddr, TcpListener};
use std::process::{Command, Stdio};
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
    panic!("omninode não ficou pronto em /readyz dentro de {timeout:?}");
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
async fn omninode_requires_volatile_flag_exits_on_sigterm_and_serves_metrics() {
    let bin = env!("CARGO_BIN_EXE_omninode-service");

    // 1. Sem --allow-volatile-state deve falhar fechado (exit != 0).
    let denied = Command::new(bin)
        .env("OMNINODE_PORT", "0")
        .env("OMNINODE_HEALTH_ADDR", reserve_loopback_addr().to_string())
        .output()
        .expect("executar omninode sem flag");
    assert!(
        !denied.status.success(),
        "omninode deveria recusar inicialização sem --allow-volatile-state"
    );
    let stderr = String::from_utf8_lossy(&denied.stderr);
    assert!(
        stderr.contains("--allow-volatile-state"),
        "stderr deveria orientar sobre --allow-volatile-state, obtido: {stderr}"
    );

    // 2. Com --allow-volatile-state deve servir /readyz e /metrics e encerrar limpo em SIGTERM.
    let health_addr = reserve_loopback_addr();
    let mut child = Command::new(bin)
        .arg("--allow-volatile-state")
        .env("OMNINODE_PORT", "0")
        .env("OMNINODE_HEALTH_ADDR", health_addr.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("iniciar omninode com --allow-volatile-state");

    wait_for_ready(health_addr, Duration::from_secs(10)).await;

    let (metrics_status, metrics_body) = http_get(health_addr, "/metrics")
        .await
        .expect("GET /metrics no omninode");
    assert_eq!(metrics_status, 200, "GET /metrics deve retornar 200");
    assert!(
        metrics_body.contains("arkhe_http_requests_total")
            || metrics_body.contains("# TYPE")
            || metrics_body.contains("http_requests_total"),
        "corpo de /metrics inesperado: {metrics_body}"
    );

    #[cfg(unix)]
    send_sigterm(child.id());

    let deadline = Instant::now() + Duration::from_secs(10);
    let exit_status = loop {
        if let Some(status) = child.try_wait().expect("aguardar saída do omninode") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("omninode ignorou SIGTERM e não encerrou em 10s");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(
        exit_status.success(),
        "omninode deveria encerrar com código 0 em SIGTERM, obtido: {exit_status}"
    );
}
