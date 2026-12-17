//! Teste consumidor de durabilidade WAL e encerramento gracioso (`SIGTERM`) do `omninode`.
//!
//! Falha se o `omninode`:
//! - perder chunks persistidos após reinicialização;
//! - entrar em pânico ao encontrar mutex envenenado;
//! - omitir `GET /metrics` no listener administrativo loopback;
//! - ignorar `SIGTERM`.

use arkhe_omninode_client::CidV1;
use omninode_service::health::{spawn_loopback_health_server, OmniNodeHealthMonitor};
use omninode_service::server::OmniNodeServer;
use omninode_service::storage::{ChunkStorage, ChunkStorageError};
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn temp_test_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-omninode-wal-{prefix}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("criar diretório temporário");
    dir
}

fn free_loopback_port() -> u16 {
    let listener = StdTcpListener::bind("127.0.0.1:0").expect("alocar porta efêmera");
    listener.local_addr().unwrap().port()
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
            std::io::Error::new(std::io::ErrorKind::InvalidData, "status HTTP inválido")
        })?;
    Ok((status, body.to_string()))
}

#[tokio::test]
async fn omninode_persists_chunks_across_restart_and_survives_sigterm() {
    let dir = temp_test_dir("recovery");
    let db_path = dir.join("omninode.sqlite");

    // 1. Persistir chunks em SQLite WAL e verificar recuperação após reinício.
    let cid_a = CidV1::from_bytes(b"chunk-alpha-payload");
    let cid_b = CidV1::from_bytes(b"chunk-beta-payload");
    {
        let storage = ChunkStorage::open(&db_path).expect("abrir ChunkStorage SQLite WAL");
        assert!(storage.is_healthy());
        storage
            .put(cid_a.clone(), b"chunk-alpha-payload".to_vec())
            .expect("gravar chunk A");
        storage
            .put(cid_b.clone(), b"chunk-beta-payload".to_vec())
            .expect("gravar chunk B");
    }

    // Reabrir a partir do disco (simulando reinício) e confirmar persistência + modo WAL.
    let reopened = ChunkStorage::open(&db_path).expect("reabrir ChunkStorage SQLite WAL");
    assert_eq!(
        reopened.get(&cid_a).expect("ler chunk A"),
        Some(b"chunk-alpha-payload".to_vec())
    );
    assert_eq!(
        reopened
            .get_by_cid_str(&cid_b.to_string_repr())
            .expect("ler chunk B"),
        Some(b"chunk-beta-payload".to_vec())
    );

    // 2. Verificar ausência de pânico em mutex envenenado (retorna Err(LockPoisoned)).
    let poisoned = ChunkStorage::in_memory().expect("criar storage em memória");
    poisoned.poison_lock_for_test();
    assert!(!poisoned.is_healthy());
    assert!(matches!(
        poisoned.get(&cid_a),
        Err(ChunkStorageError::LockPoisoned)
    ));
    assert!(matches!(
        poisoned.put(cid_a.clone(), vec![1, 2, 3]),
        Err(ChunkStorageError::LockPoisoned)
    ));

    // 3. Verificar exposição de GET /metrics no servidor administrativo loopback.
    let server = OmniNodeServer::new(reopened, 0);
    let monitor = OmniNodeHealthMonitor::new(&server);
    let (health_addr, health_handle) =
        spawn_loopback_health_server("127.0.0.1:0".parse().unwrap(), monitor.registry())
            .await
            .expect("iniciar servidor administrativo loopback");
    let (health_status, _) = http_get(health_addr, "/healthz").await.unwrap();
    assert_eq!(health_status, 200);
    let (metrics_status, metrics_body) = http_get(health_addr, "/metrics").await.unwrap();
    assert_eq!(metrics_status, 200);
    assert!(
        metrics_body.contains("http_requests_total"),
        "GET /metrics deve expor http_requests_total; obtido: {metrics_body}"
    );
    health_handle.abort();

    // 4. Iniciar o binário real `omninode-service`, validar /readyz e /metrics, enviar SIGTERM e exigir saída limpa (0).
    #[cfg(unix)]
    {
        let p2p_port = free_loopback_port();
        let admin_port = free_loopback_port();
        let admin_addr: SocketAddr = format!("127.0.0.1:{admin_port}").parse().unwrap();
        let bin = env!("CARGO_BIN_EXE_omninode-service");

        let mut child = std::process::Command::new(bin)
            .env("OMNINODE_PORT", p2p_port.to_string())
            .env("OMNINODE_HEALTH_ADDR", admin_addr.to_string())
            .env("OMNINODE_DB_PATH", &db_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("iniciar binário omninode-service");

        let mut ready = false;
        for _ in 0..50 {
            if let Ok((200, _)) = http_get(admin_addr, "/readyz").await {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(ready, "omninode-service não ficou pronto em /readyz");

        let (m_status, m_body) = http_get(admin_addr, "/metrics").await.unwrap();
        assert_eq!(m_status, 200);
        assert!(m_body.contains("http_requests_total"));

        let pid = child.id();
        let kill_status = std::process::Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status()
            .expect("enviar SIGTERM ao omninode-service");
        assert!(kill_status.success(), "falha ao enviar SIGTERM");

        let exit_status = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::task::spawn_blocking(move || child.wait()),
        )
        .await
        .expect("omninode-service ignorou SIGTERM (timeout)")
        .expect("join spawn_blocking")
        .expect("aguardar saída do omninode-service");
        assert!(
            exit_status.success(),
            "omninode-service deve sair com código 0 após SIGTERM; obtido: {exit_status:?}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}
