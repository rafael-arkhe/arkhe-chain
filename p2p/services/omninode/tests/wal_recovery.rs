use arkhe_omninode_client::{CidV1, Libp2pContentFetcher};
use arkhe_p2p_guard::PeerAllowlist;
use omninode_service::health::{
    spawn_loopback_health_server, OmniNodeHealthMonitor, DEFAULT_STORAGE_HEALTH_TIMEOUT,
};
use omninode_service::server::OmniNodeServer;
use omninode_service::storage::{ChunkStorage, ChunkStorageError, ChunkStore, SqliteChunkStore};
use omninode_service::Libp2pKeypair;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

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

#[derive(Default)]
struct GateState {
    armed: bool,
    entered: bool,
    released: bool,
}

struct BlockingGate {
    state: Mutex<GateState>,
    cvar: Condvar,
}

impl BlockingGate {
    fn new() -> Self {
        Self {
            state: Mutex::new(GateState::default()),
            cvar: Condvar::new(),
        }
    }

    fn arm(&self) {
        let mut state = self.state.lock().unwrap();
        state.armed = true;
        state.entered = false;
        state.released = false;
    }

    fn is_entered(&self) -> bool {
        self.state.lock().unwrap().entered
    }

    fn release(&self) {
        let mut state = self.state.lock().unwrap();
        state.released = true;
        state.armed = false;
        self.cvar.notify_all();
    }

    fn wait_if_armed(&self, timeout: Duration) -> bool {
        let mut state = self.state.lock().unwrap();
        if !state.armed {
            return true;
        }
        state.entered = true;
        self.cvar.notify_all();
        let deadline = Instant::now() + timeout;
        while !state.released {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            let (next_state, wait_res) = self.cvar.wait_timeout(state, remaining).unwrap();
            state = next_state;
            if wait_res.timed_out() && !state.released {
                return false;
            }
        }
        true
    }
}

struct GatedChunkStore {
    inner: SqliteChunkStore,
    read_gate: Arc<BlockingGate>,
    health_gate: Arc<BlockingGate>,
    gate_timeout: Duration,
}

impl ChunkStore for GatedChunkStore {
    fn put_chunk(&self, cid: &str, data: &[u8]) -> Result<(), ChunkStorageError> {
        self.inner.put_chunk(cid, data)
    }

    fn get_chunk(&self, cid: &str) -> Result<Option<Vec<u8>>, ChunkStorageError> {
        if !self.read_gate.wait_if_armed(self.gate_timeout) {
            return Err(ChunkStorageError::Persistence(
                "worker Tokio bloqueado durante leitura de chunk".to_string(),
            ));
        }
        self.inner.get_chunk(cid)
    }

    fn health_check(&self) -> Result<(), ChunkStorageError> {
        if !self.health_gate.wait_if_armed(self.gate_timeout) {
            return Err(ChunkStorageError::Persistence(
                "worker Tokio bloqueado durante health_check".to_string(),
            ));
        }
        self.inner.health_check()
    }
}

#[tokio::test(flavor = "current_thread")]
async fn omninode_chunk_reads_and_health_do_not_starve_tokio_workers() {
    let dir = unique_temp_dir("non-starving-workers");
    let db_path = dir.join("omninode_chunks.db");
    let payload = b"arkhe-omninode-non-starving-chunk-payload".to_vec();
    let cid = CidV1::from_bytes(&payload);

    let inner = SqliteChunkStore::open(&db_path).expect("abrir SqliteChunkStore");
    inner
        .put_chunk(&cid.to_string_repr(), &payload)
        .expect("gravar chunk inicial no SQLite WAL");

    let read_gate = Arc::new(BlockingGate::new());
    let health_gate = Arc::new(BlockingGate::new());
    let gated_store = Arc::new(GatedChunkStore {
        inner,
        read_gate: Arc::clone(&read_gate),
        health_gate: Arc::clone(&health_gate),
        gate_timeout: DEFAULT_STORAGE_HEALTH_TIMEOUT + Duration::from_secs(2),
    });
    let storage = ChunkStorage::with_store(gated_store);

    let client_identity = Libp2pKeypair::generate_ed25519();
    let client_peer_id = client_identity.public().to_peer_id();
    let admission = Arc::new(PeerAllowlist::new([client_peer_id]));

    let server = OmniNodeServer::new(
        storage,
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        Libp2pKeypair::generate_ed25519(),
        admission,
    );
    let monitor = OmniNodeHealthMonitor::new(&server);
    let (health_addr, health_handle) =
        spawn_loopback_health_server("127.0.0.1:0".parse().unwrap(), monitor.registry())
            .await
            .expect("iniciar servidor de saúde em loopback");

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let (bound_tx, bound_rx) = oneshot::channel();
    let server_task = tokio::spawn({
        let server = server.clone();
        let monitor = monitor.clone();
        async move {
            server
                .serve_until_with_health_and_addr(shutdown_rx, &monitor, Some(bound_tx))
                .await
        }
    });
    let (server_peer_id, server_addr) = bound_rx.await.expect("listener libp2p vinculado");

    // 1. Sonda /readyz executada em spawn_blocking não bloqueia o único worker Tokio.
    health_gate.arm();
    let readyz_task = tokio::spawn(async move { http_get(health_addr, "/readyz").await });

    let enter_deadline = Instant::now() + Duration::from_secs(1);
    while !health_gate.is_entered() {
        assert!(
            Instant::now() < enter_deadline,
            "sonda chunk_storage não entrou em health_check dentro do prazo"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let canary_start = Instant::now();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        canary_start.elapsed() < Duration::from_millis(250),
        "worker Tokio sofreu starvation durante /readyz"
    );
    health_gate.release();

    let (status, body) = readyz_task
        .await
        .expect("join /readyz")
        .expect("GET /readyz");
    assert_eq!(status, 200, "/readyz deveria retornar 200, corpo: {body}");
    let json: serde_json::Value = serde_json::from_str(body.trim()).expect("JSON de /readyz");
    assert_eq!(json["ready"], true);
    assert_eq!(json["components"]["chunk_storage"], "ready");

    // 2. Leitura de chunk via libp2p executada em spawn_blocking não bloqueia o único worker Tokio.
    read_gate.arm();
    let fetcher = Libp2pContentFetcher::new(client_identity, vec![(server_peer_id, server_addr)]);
    let cid_for_fetch = cid.clone();
    let fetch_task = tokio::spawn(async move { fetcher.fetch_async(&cid_for_fetch).await });

    let read_enter_deadline = Instant::now() + Duration::from_secs(2);
    while !read_gate.is_entered() {
        assert!(
            Instant::now() < read_enter_deadline,
            "leitura de chunk libp2p não entrou em get_chunk dentro do prazo"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let canary_start = Instant::now();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        canary_start.elapsed() < Duration::from_millis(250),
        "worker Tokio sofreu starvation durante leitura de chunk libp2p"
    );
    read_gate.release();

    let fetched = fetch_task
        .await
        .expect("join fetch_async")
        .expect("fetch_async deve retornar o chunk sem starvation");
    assert_eq!(fetched, payload);

    // 3. Sonda chunk_storage travada falha fechada por timeout sem bloquear o worker Tokio.
    health_gate.arm();
    let stalled_readyz = tokio::spawn(async move { http_get(health_addr, "/readyz").await });

    let mut canary_ticks = 0u32;
    let timeout_start = Instant::now();
    let (stalled_status, stalled_body) = loop {
        if stalled_readyz.is_finished() {
            break stalled_readyz
                .await
                .expect("join /readyz travado")
                .expect("GET /readyz travado");
        }
        assert!(
            timeout_start.elapsed() < DEFAULT_STORAGE_HEALTH_TIMEOUT + Duration::from_secs(1),
            "/readyz travado não expirou dentro do timeout configurado"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        canary_ticks += 1;
    };
    health_gate.release();

    assert!(
        canary_ticks >= 5,
        "worker Tokio deveria continuar respondendo durante timeout da sonda (ticks={canary_ticks})"
    );
    assert_eq!(
        stalled_status, 503,
        "/readyz deveria falhar fechado com 503 no timeout, corpo: {stalled_body}"
    );
    let stalled_json: serde_json::Value =
        serde_json::from_str(stalled_body.trim()).expect("JSON de /readyz travado");
    assert_eq!(stalled_json["ready"], false);
    assert_eq!(stalled_json["components"]["chunk_storage"], "unavailable");

    let _ = shutdown_tx.send(());
    server_task
        .await
        .expect("join server_task")
        .expect("encerramento limpo do OmniNodeServer");
    health_handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
