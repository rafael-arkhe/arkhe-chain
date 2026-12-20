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

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn omninode_chunk_reads_and_health_do_not_starve_tokio_workers() {
    use omninode_service::health::{spawn_loopback_health_server, OmniNodeHealthMonitor};
    use omninode_service::server::OmniNodeServer;
    use omninode_service::storage::{ChunkStorageError, ChunkStore};
    use std::sync::Arc;

    // 1. Banco SQLite WAL real: leituras assíncronas via conexão somente-leitura e /readyz
    //    funcionam concorrentemente sem travar o worker Tokio único.
    let dir = unique_temp_dir("async-wal-reads");
    let db_path = dir.join("omninode_async_chunks.db");
    let wal_payload = b"arkhe-omninode-async-wal-chunk".to_vec();
    let wal_cid = CidV1::from_bytes(&wal_payload);
    let wal_storage =
        ChunkStorage::open(&db_path).expect("abrir SQLite WAL para leitura assíncrona");
    wal_storage
        .put(wal_cid.clone(), wal_payload.clone())
        .expect("gravar chunk inicial no WAL");

    let wal_server = OmniNodeServer::new(
        wal_storage.clone(),
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        libp2p_identity::Keypair::generate_ed25519(),
        Arc::new(arkhe_p2p_guard::DenyAllAdmissionPolicy),
    );
    let wal_monitor = OmniNodeHealthMonitor::new(&wal_server);
    wal_monitor.set_listener_ready(true);
    wal_monitor.beat();
    let (wal_health_addr, wal_health_handle) =
        spawn_loopback_health_server("127.0.0.1:0".parse().unwrap(), wal_monitor.registry())
            .await
            .expect("iniciar servidor de saúde WAL");

    let (read_res, probe_res) = tokio::join!(
        wal_storage.get_by_cid_str_async(wal_cid.to_string_repr()),
        http_get(wal_health_addr, "/readyz"),
    );
    assert_eq!(read_res.expect("leitura assíncrona WAL"), Some(wal_payload));
    let (status, body) = probe_res.expect("sonda /readyz WAL");
    assert_eq!(status, 200);
    let json: serde_json::Value = serde_json::from_str(body.trim()).expect("JSON /readyz WAL");
    assert_eq!(json["ready"], true);
    assert_eq!(json["components"]["chunk_storage"], "ready");
    wal_health_handle.abort();

    // 2. Leituras bloqueantes lentas em runtime de 1 worker NÃO podem causar starvation em /readyz.
    struct SlowReadChunkStore {
        read_delay: Duration,
        payload: Vec<u8>,
    }

    impl ChunkStore for SlowReadChunkStore {
        fn put_chunk(&self, _cid: &str, _data: &[u8]) -> Result<(), ChunkStorageError> {
            Ok(())
        }

        fn get_chunk(&self, _cid: &str) -> Result<Option<Vec<u8>>, ChunkStorageError> {
            std::thread::sleep(self.read_delay);
            Ok(Some(self.payload.clone()))
        }

        fn health_check(&self) -> Result<(), ChunkStorageError> {
            Ok(())
        }
    }

    let slow_payload = b"arkhe-slow-read-payload".to_vec();
    let slow_storage = ChunkStorage::with_store(Arc::new(SlowReadChunkStore {
        read_delay: Duration::from_millis(300),
        payload: slow_payload.clone(),
    }));
    let slow_server = OmniNodeServer::new(
        slow_storage.clone(),
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        libp2p_identity::Keypair::generate_ed25519(),
        Arc::new(arkhe_p2p_guard::DenyAllAdmissionPolicy),
    );
    let slow_monitor = OmniNodeHealthMonitor::new(&slow_server);
    slow_monitor.set_listener_ready(true);
    slow_monitor.beat();
    let (slow_health_addr, slow_health_handle) =
        spawn_loopback_health_server("127.0.0.1:0".parse().unwrap(), slow_monitor.registry())
            .await
            .expect("iniciar servidor de saúde com leitura lenta");

    let mut read_tasks = Vec::new();
    for idx in 0..4 {
        let storage = slow_storage.clone();
        read_tasks.push(tokio::spawn(async move {
            storage
                .get_by_cid_str_async(format!("cid-slow-{idx}"))
                .await
        }));
    }

    // Dá um passo no agendador para garantir que as tarefas de leitura já iniciaram.
    tokio::time::sleep(Duration::from_millis(20)).await;

    let probe_started = Instant::now();
    let (probe_status, probe_body) = http_get(slow_health_addr, "/readyz")
        .await
        .expect("consultar /readyz durante leituras bloqueantes");
    let probe_elapsed = probe_started.elapsed();
    assert_eq!(probe_status, 200);
    let probe_json: serde_json::Value =
        serde_json::from_str(probe_body.trim()).expect("JSON /readyz durante leituras");
    assert_eq!(probe_json["ready"], true);
    assert_eq!(probe_json["components"]["chunk_storage"], "ready");
    assert!(
        probe_elapsed < Duration::from_millis(200),
        "/readyz sofreu starvation por leituras bloqueantes no worker Tokio único: {probe_elapsed:?}"
    );

    for task in read_tasks {
        assert_eq!(
            task.await
                .expect("join tarefa de leitura")
                .expect("leitura OK"),
            Some(slow_payload.clone())
        );
    }
    slow_health_handle.abort();

    // 3. Se health_check exceder o timeout configurado, AsyncHealthCheck deve falhar fechado (503)
    //    rapidamente sem aguardar o bloqueio completo nem travar o worker Tokio.
    struct HangingHealthChunkStore {
        health_delay: Duration,
    }

    impl ChunkStore for HangingHealthChunkStore {
        fn put_chunk(&self, _cid: &str, _data: &[u8]) -> Result<(), ChunkStorageError> {
            Ok(())
        }

        fn get_chunk(&self, _cid: &str) -> Result<Option<Vec<u8>>, ChunkStorageError> {
            Ok(None)
        }

        fn health_check(&self) -> Result<(), ChunkStorageError> {
            std::thread::sleep(self.health_delay);
            Ok(())
        }
    }

    let hanging_storage = ChunkStorage::with_store(Arc::new(HangingHealthChunkStore {
        health_delay: Duration::from_millis(600),
    }))
    .with_health_check_timeout(Duration::from_millis(80));

    let hanging_server = OmniNodeServer::new(
        hanging_storage.clone(),
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        libp2p_identity::Keypair::generate_ed25519(),
        Arc::new(arkhe_p2p_guard::DenyAllAdmissionPolicy),
    );
    let hanging_monitor = OmniNodeHealthMonitor::new(&hanging_server);
    hanging_monitor.set_listener_ready(true);
    hanging_monitor.beat();
    let (hanging_health_addr, hanging_health_handle) =
        spawn_loopback_health_server("127.0.0.1:0".parse().unwrap(), hanging_monitor.registry())
            .await
            .expect("iniciar servidor de saúde com sonda travada");

    let timeout_started = Instant::now();
    let (timeout_status, timeout_body) = http_get(hanging_health_addr, "/readyz")
        .await
        .expect("consultar /readyz com sonda excedendo timeout");
    let timeout_elapsed = timeout_started.elapsed();
    assert_eq!(timeout_status, 503);
    let timeout_json: serde_json::Value =
        serde_json::from_str(timeout_body.trim()).expect("JSON /readyz com timeout");
    assert_eq!(timeout_json["ready"], false);
    assert_eq!(timeout_json["components"]["chunk_storage"], "unavailable");
    assert!(
        timeout_elapsed < Duration::from_millis(350),
        "AsyncHealthCheck excedeu o timeout configurado ao responder /readyz: {timeout_elapsed:?}"
    );
    assert!(!hanging_storage.is_healthy_async().await);

    hanging_health_handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
