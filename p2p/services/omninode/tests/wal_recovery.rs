use arkhe_omninode_client::CidV1;
use omninode_service::storage::ChunkStorage;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn unique_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-omninode-{label}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn free_loopback_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

async fn http_get(addr: SocketAddr, path: &str) -> std::io::Result<(u16, String)> {
    let mut stream = TcpStream::connect(addr).await?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await?;
    let (head, body) = raw.split_once("\r\n\r\n").ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "resposta HTTP inválida")
    })?;
    let status: u16 = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "status HTTP ausente")
        })?;
    Ok((status, body.to_string()))
}

#[tokio::test]
async fn omninode_persists_chunks_across_restart_and_survives_sigterm() {
    let dir = unique_temp_dir("wal-recovery");
    let db_path = dir.join("omninode_chunks.db");

    // 1. Grava chunks no armazenamento SQLite WAL e descarta a instância (simulando reinício).
    let payload_a = b"arkhe-omninode-chunk-alpha-v1".to_vec();
    let payload_b = b"arkhe-omninode-chunk-beta-v2".to_vec();
    let cid_a = CidV1::from_bytes(&payload_a);
    let cid_b = CidV1::from_bytes(&payload_b);
    {
        let store = ChunkStorage::open(&db_path).expect("abrir SQLite WAL do omninode");
        assert!(store.is_healthy());
        store
            .put(cid_a.clone(), payload_a.clone())
            .expect("gravar chunk A");
        store
            .put(cid_b.clone(), payload_b.clone())
            .expect("gravar chunk B");
        assert_eq!(store.get(&cid_a).unwrap(), Some(payload_a.clone()));
    }

    // 2. Reabre o mesmo arquivo SQLite WAL e verifica que os chunks sobreviveram ao reinício.
    {
        let reopened = ChunkStorage::open(&db_path).expect("reabrir SQLite WAL do omninode");
        assert!(reopened.is_healthy());
        assert_eq!(
            reopened.get(&cid_a).unwrap(),
            Some(payload_a.clone()),
            "chunk A deve sobreviver após reinício"
        );
        assert_eq!(
            reopened.get_by_cid_str(&cid_b.to_string_repr()).unwrap(),
            Some(payload_b.clone()),
            "chunk B deve sobreviver após reinício"
        );
    }

    // 3. Inicia o binário real omninode-service, valida /readyz e /metrics e envia SIGTERM.
    let bind_addr = free_loopback_addr();
    let health_addr = free_loopback_addr();
    let bin = env!("CARGO_BIN_EXE_omninode-service");
    let mut child = Command::new(bin)
        .env("OMNINODE_STORAGE_PATH", &db_path)
        .env(
            "OMNINODE_IDENTITY_KEY_PATH",
            dir.join("omninode-identity.key"),
        )
        .env("OMNINODE_BIND_ADDR", bind_addr.to_string())
        .env("OMNINODE_HEALTH_ADDR", health_addr.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("iniciar binário omninode-service");

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut ready = false;
    while Instant::now() < deadline {
        if let Ok((200, _)) = http_get(health_addr, "/readyz").await {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ready, "omninode-service não ficou pronto em /readyz");

    let (metrics_status, metrics_body) = http_get(health_addr, "/metrics")
        .await
        .expect("consultar /metrics do omninode-service");
    assert_eq!(metrics_status, 200);
    assert!(
        metrics_body.contains("# TYPE") || metrics_body.contains("http_requests_total"),
        "esperado texto Prometheus em /metrics, obtido: {metrics_body}"
    );

    #[cfg(unix)]
    {
        let pid = child.id().to_string();
        let kill_status = Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .expect("enviar SIGTERM ao omninode-service");
        assert!(kill_status.success());

        let wait_deadline = Instant::now() + Duration::from_secs(10);
        let exit_status = loop {
            if let Some(status) = child
                .try_wait()
                .expect("consultar saída do omninode-service")
            {
                break status;
            }
            assert!(
                Instant::now() < wait_deadline,
                "omninode-service não encerrou após SIGTERM"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert_eq!(
            exit_status.code(),
            Some(0),
            "omninode-service deve sair com código 0 após SIGTERM"
        );
    }

    #[cfg(not(unix))]
    {
        let _ = child.kill();
        let _ = child.wait();
    }

    let _ = std::fs::remove_dir_all(&dir);
}
