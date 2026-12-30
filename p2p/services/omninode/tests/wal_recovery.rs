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
        .arg("--allow-insecure-no-kya-handshake")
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

    fn load_router_state(&self) -> Result<Option<(Vec<u8>, Vec<u8>)>, ChunkStorageError> {
        self.inner.load_router_state()
    }

    fn save_router_state(
        &self,
        chain_cbor: &[u8],
        replay_cbor: &[u8],
    ) -> Result<(), ChunkStorageError> {
        self.inner.save_router_state(chain_cbor, replay_cbor)
    }

    fn append_router_step(
        &self,
        step: &omninode_service::storage::PersistedStepRecord,
        nonce: Option<&omninode_service::storage::PersistedReplayNonce>,
    ) -> Result<(), ChunkStorageError> {
        self.inner.append_router_step(step, nonce)
    }

    fn load_incremental_router_state(
        &self,
    ) -> Result<Option<omninode_service::storage::PersistedIncrementalRouterState>, ChunkStorageError>
    {
        self.inner.load_incremental_router_state()
    }

    fn load_legacy_router_state(&self) -> Result<Option<(Vec<u8>, Vec<u8>)>, ChunkStorageError> {
        self.inner.load_legacy_router_state()
    }

    fn migrate_legacy_router_state(
        &self,
        steps: &[omninode_service::storage::PersistedStepRecord],
        nonces: &[omninode_service::storage::PersistedReplayNonce],
    ) -> Result<(), ChunkStorageError> {
        self.inner.migrate_legacy_router_state(steps, nonces)
    }
}

#[tokio::test(flavor = "current_thread")]
async fn omninode_libp2p_chunk_reads_and_health_do_not_starve_current_thread_worker() {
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
    )
    .with_insecure_no_kya_handshake();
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

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn omninode_chunk_reads_and_health_do_not_starve_tokio_workers() {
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

#[tokio::test]
async fn omninode_binary_admits_snapshot_peer_and_rejects_untrusted_peer() {
    use arkhe_consensus_core::ValidatorRegistry;
    use arkhe_openclaw::reputation::{AgentReputationTracker, ReputationStateSnapshot};
    use arkhe_p2p_guard::{ed25519_pubkey_from_keypair, StakeAdmissionConfig};
    use omninode_service::admission::AdmissionSnapshotFile;
    use omninode_service::libp2p_transport::{load_or_create_persistent_keypair, send_request};
    use omninode_service::server::{OmniNodeRequest, OmniNodeResponse};
    use std::collections::HashSet;

    let dir = unique_temp_dir("admission-snapshot-e2e");
    let db_path = dir.join("omninode_chunks.db");
    let identity_path = dir.join("omninode-identity.key");
    let snapshot_path = dir.join("admission_snapshot.cbor");
    let bin = env!("CARGO_BIN_EXE_omninode-service");

    let server_identity =
        load_or_create_persistent_keypair(&identity_path).expect("criar identidade do servidor");
    let server_peer_id = server_identity.public().to_peer_id();

    let authorized_kp = Libp2pKeypair::generate_ed25519();
    let authorized_peer_id = authorized_kp.public().to_peer_id();
    let authorized_pk =
        ed25519_pubkey_from_keypair(&authorized_kp).expect("chave pública Ed25519 autorizada");

    let backup_kp = Libp2pKeypair::generate_ed25519();
    let backup_pk =
        ed25519_pubkey_from_keypair(&backup_kp).expect("chave pública Ed25519 de backup");

    let low_stake_kp = Libp2pKeypair::generate_ed25519();
    let low_stake_pk =
        ed25519_pubkey_from_keypair(&low_stake_kp).expect("chave pública Ed25519 baixo stake");

    let untrusted_kp = Libp2pKeypair::generate_ed25519();

    let mut tracker = AgentReputationTracker::with_policy(100_000, 1);
    tracker
        .enroll_validator(authorized_pk, 250_000, 1)
        .expect("inscrever validador autorizado")
        .record_successes(10);
    tracker
        .enroll_validator(backup_pk, 250_000, 1)
        .expect("inscrever validador de backup")
        .record_successes(10);
    tracker
        .enroll_validator(low_stake_pk, 100_000, 1)
        .expect("inscrever validador com stake abaixo do limiar configurado")
        .record_successes(10);

    let mut registry = ValidatorRegistry::new();
    registry
        .onboard_bonded("val-authorized", authorized_pk, 250_000)
        .expect("registrar validador autorizado");
    registry
        .onboard_bonded("val-backup", backup_pk, 250_000)
        .expect("registrar validador de backup");
    registry
        .onboard_bonded("val-low-stake", low_stake_pk, 100_000)
        .expect("registrar validador baixo stake");

    let rep_snap_v1 =
        ReputationStateSnapshot::from_tracker(&tracker, &HashSet::new()).expect("snapshot v1");
    let pinned_root = rep_snap_v1.reputation_state_root();
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let admission_config = StakeAdmissionConfig {
        min_bonded_stake: 200_000,
        min_reputation_bps: 5_000,
        max_snapshot_age_secs: 300,
        max_snapshot_future_skew_secs: 30,
        current_epoch: 5,
    };

    let write_snapshot_atomic = |file: &AdmissionSnapshotFile| {
        let bytes = file
            .to_canonical_cbor()
            .expect("codificar snapshot em CBOR canônico");
        let tmp_path = dir.join("admission_snapshot.cbor.tmp");
        std::fs::write(&tmp_path, &bytes).expect("gravar snapshot temporário");
        std::fs::rename(&tmp_path, &snapshot_path).expect("publicar snapshot atomicamente");
    };

    let snap_file_v1 = AdmissionSnapshotFile {
        reputation_snapshot: rep_snap_v1,
        validator_registry: Some(registry.clone()),
        captured_at_unix_secs: now_unix,
        expected_reputation_state_root: Some(pinned_root),
        config: Some(admission_config),
    };
    write_snapshot_atomic(&snap_file_v1);

    // 1. Subida inicial com raiz pinada divergente deve abortar fail-closed (exit 1).
    let wrong_root = arkhe_core::hash_blake3(b"divergent-startup-root").to_hex();
    let bad_root_status = Command::new(bin)
        .env("OMNINODE_STORAGE_PATH", &db_path)
        .env("OMNINODE_IDENTITY_KEY_PATH", &identity_path)
        .env("OMNINODE_BIND_ADDR", free_loopback_addr().to_string())
        .env("OMNINODE_HEALTH_ADDR", free_loopback_addr().to_string())
        .env("OMNINODE_ADMISSION_SNAPSHOT_PATH", &snapshot_path)
        .env("OMNINODE_EXPECTED_REPUTATION_ROOT", &wrong_root)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("executar omninode-service com raiz divergente");
    assert_eq!(
        bad_root_status.code(),
        Some(1),
        "omninode-service deve abortar com código 1 quando OMNINODE_EXPECTED_REPUTATION_ROOT diverge"
    );

    // 2. Subida inicial com snapshot válido + root pinning + reload periódico (1s) + /readyz estrito.
    let bind_addr = free_loopback_addr();
    let health_addr = free_loopback_addr();
    let remote_addr: omninode_service::Multiaddr =
        format!("/ip4/127.0.0.1/tcp/{}", bind_addr.port())
            .parse()
            .expect("multiaddr válido");

    let mut child = Command::new(bin)
        .arg("--allow-insecure-no-kya-handshake")
        .env("OMNINODE_STORAGE_PATH", &db_path)
        .env("OMNINODE_IDENTITY_KEY_PATH", &identity_path)
        .env("OMNINODE_BIND_ADDR", bind_addr.to_string())
        .env("OMNINODE_HEALTH_ADDR", health_addr.to_string())
        .env("OMNINODE_ADMISSION_SNAPSHOT_PATH", &snapshot_path)
        .env("OMNINODE_EXPECTED_REPUTATION_ROOT", pinned_root.to_hex())
        .env("OMNINODE_ADMISSION_RELOAD_SECS", "1")
        .env("OMNINODE_REQUIRE_ADMISSION_SNAPSHOT", "true")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("iniciar binário omninode-service com snapshot anti-Sybil");

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut ready_body = String::new();
    let mut ready = false;
    while Instant::now() < deadline {
        if let Ok((200, body)) = http_get(health_addr, "/readyz").await {
            ready_body = body;
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        ready,
        "omninode-service não ficou pronto em /readyz com snapshot válido"
    );
    let ready_json: serde_json::Value =
        serde_json::from_str(ready_body.trim()).expect("JSON de /readyz");
    assert_eq!(ready_json["ready"], true);
    assert_eq!(ready_json["components"]["admission_snapshot"], "ready");

    // 3. Peer autorizado no snapshot recebe OmniNodeResponse::ChainStatus via libp2p real.
    let ok_resp = send_request(
        &authorized_kp,
        server_peer_id,
        remote_addr.clone(),
        &OmniNodeRequest::ChainStatus,
    )
    .await
    .expect("peer autorizado no snapshot deve receber resposta ChainStatus");
    assert!(
        matches!(ok_resp, OmniNodeResponse::ChainStatus { .. }),
        "esperado OmniNodeResponse::ChainStatus, obtido: {ok_resp:?}"
    );

    // 4. Peer fora do snapshot e peer com stake insuficiente são rejeitados.
    let untrusted_res = send_request(
        &untrusted_kp,
        server_peer_id,
        remote_addr.clone(),
        &OmniNodeRequest::ChainStatus,
    )
    .await;
    assert!(
        untrusted_res.is_err(),
        "peer fora do snapshot deveria ser rejeitado, obtido: {untrusted_res:?}"
    );

    let low_stake_res = send_request(
        &low_stake_kp,
        server_peer_id,
        remote_addr.clone(),
        &OmniNodeRequest::ChainStatus,
    )
    .await;
    assert!(
        low_stake_res.is_err(),
        "peer com stake insuficiente deveria ser rejeitado, obtido: {low_stake_res:?}"
    );

    // 5. Atualiza o snapshot em disco revogando (jailed) o peer autorizado sem restart.
    let mut jailed_set = HashSet::new();
    jailed_set.insert(authorized_peer_id.to_string());
    let rep_snap_revoked =
        ReputationStateSnapshot::from_tracker(&tracker, &jailed_set).expect("snapshot revogado");
    assert_eq!(
        rep_snap_revoked.reputation_state_root(),
        pinned_root,
        "jailed_validators preserva reputation_state_root pinado"
    );
    let snap_file_revoked = AdmissionSnapshotFile {
        reputation_snapshot: rep_snap_revoked,
        validator_registry: Some(registry),
        captured_at_unix_secs: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
        expected_reputation_state_root: Some(pinned_root),
        config: Some(admission_config),
    };
    write_snapshot_atomic(&snap_file_revoked);

    let reload_deadline = Instant::now() + Duration::from_secs(6);
    let mut revoked_observed = false;
    while Instant::now() < reload_deadline {
        let res = send_request(
            &authorized_kp,
            server_peer_id,
            remote_addr.clone(),
            &OmniNodeRequest::ChainStatus,
        )
        .await;
        if res.is_err() {
            revoked_observed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        revoked_observed,
        "reloader deveria revogar peer autorizado sem restart após atualização do snapshot"
    );

    // Peer de backup continua admitido após a recarga válida.
    let backup_resp = send_request(
        &backup_kp,
        server_peer_id,
        remote_addr.clone(),
        &OmniNodeRequest::ChainStatus,
    )
    .await
    .expect("peer de backup deve permanecer admitido após recarga válida");
    assert!(matches!(backup_resp, OmniNodeResponse::ChainStatus { .. }));

    // 6. Grava snapshot com reputation_state_root divergente -> reloader degrada para InvalidStateRoot e /readyz retorna 503.
    let mut tampered_tracker = AgentReputationTracker::with_policy(100_000, 1);
    tampered_tracker
        .enroll_validator(backup_pk, 500_000, 1)
        .expect("inscrever validador adulterado")
        .record_successes(10);
    let tampered_rep_snap =
        ReputationStateSnapshot::from_tracker(&tampered_tracker, &HashSet::new())
            .expect("snapshot adulterado");
    assert_ne!(tampered_rep_snap.reputation_state_root(), pinned_root);
    let tampered_file = AdmissionSnapshotFile {
        reputation_snapshot: tampered_rep_snap,
        validator_registry: None,
        captured_at_unix_secs: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
        expected_reputation_state_root: None,
        config: Some(admission_config),
    };
    write_snapshot_atomic(&tampered_file);

    let degrade_deadline = Instant::now() + Duration::from_secs(6);
    let mut degraded_readyz = false;
    while Instant::now() < degrade_deadline {
        if let Ok((503, body)) = http_get(health_addr, "/readyz").await {
            if let Ok(json) = serde_json::from_str::<serde_json::Value>(body.trim()) {
                if json["components"]["admission_snapshot"] == "unavailable" {
                    degraded_readyz = true;
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        degraded_readyz,
        "/readyz deveria retornar 503 (admission_snapshot=unavailable) após falha de root pinning na recarga"
    );

    let backup_after_tamper = send_request(
        &backup_kp,
        server_peer_id,
        remote_addr,
        &OmniNodeRequest::ChainStatus,
    )
    .await;
    assert!(
        backup_after_tamper.is_err(),
        "após degradação para InvalidStateRoot, todos os pares devem ser recusados (fail-closed)"
    );

    // 7. Encerra o processo com SIGTERM e valida código de saída 0.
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

#[tokio::test]
async fn omninode_binary_routes_trusted_afir_and_rejects_replay_over_libp2p() {
    use arkhe_afir::AfirSigner;
    use arkhe_consensus_core::ValidatorRegistry;
    use arkhe_crypto::MlDsa65KeyPair;
    use arkhe_inference_router::{AttestationProof, ProvenanceRoute, VerifiedProofArtifact};
    use arkhe_openclaw::reputation::{AgentReputationTracker, ReputationStateSnapshot};
    use arkhe_p2p_guard::{ed25519_pubkey_from_keypair, StakeAdmissionConfig};
    use omninode_service::admission::AdmissionSnapshotFile;
    use omninode_service::libp2p_transport::{load_or_create_persistent_keypair, send_request};
    use omninode_service::server::{OmniNodeRequest, OmniNodeResponse};
    use std::collections::HashSet;

    let dir = unique_temp_dir("router-config-afir-e2e");
    let db_path = dir.join("omninode_chunks.db");
    let identity_path = dir.join("omninode-identity.key");
    let snapshot_path = dir.join("admission_snapshot.cbor");
    let router_config_path = dir.join("router_config.json");
    let invalid_router_config_path = dir.join("invalid_router_config.json");
    let bin = env!("CARGO_BIN_EXE_omninode-service");

    let server_identity =
        load_or_create_persistent_keypair(&identity_path).expect("criar identidade do servidor");
    let server_peer_id = server_identity.public().to_peer_id();

    let authorized_kp = Libp2pKeypair::generate_ed25519();
    let authorized_pk =
        ed25519_pubkey_from_keypair(&authorized_kp).expect("chave pública Ed25519 autorizada");

    let mut tracker = AgentReputationTracker::with_policy(100_000, 1);
    tracker
        .enroll_validator(authorized_pk, 250_000, 1)
        .expect("inscrever validador autorizado")
        .record_successes(10);

    let mut registry = ValidatorRegistry::new();
    registry
        .onboard_bonded("val-authorized", authorized_pk, 250_000)
        .expect("registrar validador autorizado");

    let rep_snap =
        ReputationStateSnapshot::from_tracker(&tracker, &HashSet::new()).expect("snapshot");
    let pinned_root = rep_snap.reputation_state_root();
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let admission_config = StakeAdmissionConfig {
        min_bonded_stake: 200_000,
        min_reputation_bps: 5_000,
        max_snapshot_age_secs: 300,
        max_snapshot_future_skew_secs: 30,
        current_epoch: 5,
    };
    let snap_file = AdmissionSnapshotFile {
        reputation_snapshot: rep_snap,
        validator_registry: Some(registry),
        captured_at_unix_secs: now_unix,
        expected_reputation_state_root: Some(pinned_root),
        config: Some(admission_config),
    };
    std::fs::write(
        &snapshot_path,
        snap_file
            .to_canonical_cbor()
            .expect("codificar snapshot em CBOR canônico"),
    )
    .expect("gravar snapshot de admissão");

    let trusted_signer = AfirSigner::new(MlDsa65KeyPair::generate());
    let untrusted_signer = AfirSigner::new(MlDsa65KeyPair::generate());

    let valid_router_json = serde_json::json!({
        "trusted_afir_keys_hex": [hex::encode(&trusted_signer.public_key().key_bytes)]
    });
    std::fs::write(
        &router_config_path,
        serde_json::to_vec(&valid_router_json).expect("serializar router_config válido"),
    )
    .expect("gravar router_config válido");

    // 1. Subida com OMNINODE_ROUTER_CONFIG_PATH inválido deve falhar fechado com código 1.
    std::fs::write(
        &invalid_router_config_path,
        br#"{"trusted_afir_keys_hex": ["deadbeef"]}"#,
    )
    .expect("gravar router_config inválido");
    let invalid_status = Command::new(bin)
        .env("OMNINODE_STORAGE_PATH", &db_path)
        .env("OMNINODE_IDENTITY_KEY_PATH", &identity_path)
        .env("OMNINODE_BIND_ADDR", free_loopback_addr().to_string())
        .env("OMNINODE_HEALTH_ADDR", free_loopback_addr().to_string())
        .env("OMNINODE_ADMISSION_SNAPSHOT_PATH", &snapshot_path)
        .env("OMNINODE_ROUTER_CONFIG_PATH", &invalid_router_config_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("executar omninode-service com router_config inválido");
    assert_eq!(
        invalid_status.code(),
        Some(1),
        "omninode-service deve abortar com código 1 quando OMNINODE_ROUTER_CONFIG_PATH é inválido"
    );

    // 2. Sobe o binário com snapshot de admissão + configuração declarativa do roteador.
    let bind_addr = free_loopback_addr();
    let health_addr = free_loopback_addr();
    let remote_addr: omninode_service::Multiaddr =
        format!("/ip4/127.0.0.1/tcp/{}", bind_addr.port())
            .parse()
            .expect("multiaddr válido");

    let mut child = Command::new(bin)
        .arg("--allow-insecure-no-kya-handshake")
        .env("OMNINODE_STORAGE_PATH", &db_path)
        .env("OMNINODE_IDENTITY_KEY_PATH", &identity_path)
        .env("OMNINODE_BIND_ADDR", bind_addr.to_string())
        .env("OMNINODE_HEALTH_ADDR", health_addr.to_string())
        .env("OMNINODE_ADMISSION_SNAPSHOT_PATH", &snapshot_path)
        .env("OMNINODE_ROUTER_CONFIG_PATH", &router_config_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("iniciar binário omninode-service com OMNINODE_ROUTER_CONFIG_PATH");

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut ready = false;
    while Instant::now() < deadline {
        if let Ok((200, _)) = http_get(health_addr, "/readyz").await {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        ready,
        "omninode-service não ficou pronto em /readyz com OMNINODE_ROUTER_CONFIG_PATH válido"
    );

    let in_d = arkhe_core::hash_blake3(b"e2e-afir-prompt");
    let out_d = arkhe_core::hash_blake3(b"e2e-afir-completion");

    // 3. PreviewNextRoot -> chain_len == 0
    let candidate_root = match send_request(
        &authorized_kp,
        server_peer_id,
        remote_addr.clone(),
        &OmniNodeRequest::PreviewNextRoot {
            input_digest: in_d,
            output_digest: out_d,
        },
    )
    .await
    .expect("PreviewNextRoot inicial via libp2p")
    {
        OmniNodeResponse::NextRoot {
            inference_root,
            chain_len,
        } => {
            assert_eq!(chain_len, 0);
            inference_root
        }
        other => panic!("esperado OmniNodeResponse::NextRoot, obtido: {other:?}"),
    };

    // 4. RouteInference com recibo AFiR assinado por chave ML-DSA-65 confiável -> sucesso e chain_len == 1.
    let receipt_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let nonce_1 = [0x33u8; 16];
    let trusted_receipt = trusted_signer
        .issue_receipt(
            "sess-e2e-1",
            1,
            receipt_ts,
            nonce_1,
            "bafk2-e2e-model",
            in_d,
            out_d,
            candidate_root,
        )
        .expect("emitir recibo AFiR confiável");

    let route_resp = send_request(
        &authorized_kp,
        server_peer_id,
        remote_addr.clone(),
        &OmniNodeRequest::RouteInference {
            session_id: "sess-e2e-1".to_string(),
            input_digest: in_d,
            output_digest: out_d,
            proof: AttestationProof::Afir(trusted_receipt.clone()),
        },
    )
    .await
    .expect("RouteInference com recibo AFiR confiável");
    match route_resp {
        OmniNodeResponse::Routed { envelope } => {
            assert_eq!(envelope.route, ProvenanceRoute::AfirDefault);
            assert_eq!(envelope.inference_root, candidate_root);
            assert_eq!(
                envelope.proof,
                VerifiedProofArtifact::Afir(trusted_receipt.clone())
            );
        }
        other => panic!("esperado OmniNodeResponse::Routed, obtido: {other:?}"),
    }

    match send_request(
        &authorized_kp,
        server_peer_id,
        remote_addr.clone(),
        &OmniNodeRequest::ChainStatus,
    )
    .await
    .expect("ChainStatus após roteamento válido")
    {
        OmniNodeResponse::ChainStatus {
            inference_root,
            chain_len,
        } => {
            assert_eq!(chain_len, 1);
            assert_eq!(inference_root, candidate_root);
        }
        other => panic!("esperado OmniNodeResponse::ChainStatus, obtido: {other:?}"),
    }

    // 5. Reenviar o mesmo recibo deve ser rejeitado sem mutar a cadeia.
    let duplicate_resp = send_request(
        &authorized_kp,
        server_peer_id,
        remote_addr.clone(),
        &OmniNodeRequest::RouteInference {
            session_id: "sess-e2e-1".to_string(),
            input_digest: in_d,
            output_digest: out_d,
            proof: AttestationProof::Afir(trusted_receipt),
        },
    )
    .await
    .expect("reenvio de recibo AFiR");
    assert!(
        matches!(duplicate_resp, OmniNodeResponse::Error { .. }),
        "reenvio do mesmo recibo deveria falhar, obtido: {duplicate_resp:?}"
    );

    // 6. Novo recibo vinculado à próxima raiz mas reutilizando (session_id, nonce) deve ser rejeitado pelo ReplayGuard.
    let next_root = match send_request(
        &authorized_kp,
        server_peer_id,
        remote_addr.clone(),
        &OmniNodeRequest::PreviewNextRoot {
            input_digest: in_d,
            output_digest: out_d,
        },
    )
    .await
    .expect("PreviewNextRoot após primeiro passo")
    {
        OmniNodeResponse::NextRoot {
            inference_root,
            chain_len,
        } => {
            assert_eq!(chain_len, 1);
            inference_root
        }
        other => panic!("esperado OmniNodeResponse::NextRoot, obtido: {other:?}"),
    };

    let replayed_nonce_receipt = trusted_signer
        .issue_receipt(
            "sess-e2e-1",
            2,
            receipt_ts,
            nonce_1,
            "bafk2-e2e-model",
            in_d,
            out_d,
            next_root,
        )
        .expect("emitir recibo com nonce reutilizado");
    let replay_resp = send_request(
        &authorized_kp,
        server_peer_id,
        remote_addr.clone(),
        &OmniNodeRequest::RouteInference {
            session_id: "sess-e2e-1".to_string(),
            input_digest: in_d,
            output_digest: out_d,
            proof: AttestationProof::Afir(replayed_nonce_receipt),
        },
    )
    .await
    .expect("RouteInference com nonce reutilizado");
    match replay_resp {
        OmniNodeResponse::Error { message } => {
            assert!(
                message.contains("Nonce AFiR reutilizado"),
                "erro deveria indicar replay de nonce, obtido: {message}"
            );
        }
        other => panic!("esperado OmniNodeResponse::Error por replay, obtido: {other:?}"),
    }

    // 7. Recibo assinado por chave ML-DSA-65 não confiável deve ser rejeitado sem mutar a cadeia.
    let untrusted_receipt = untrusted_signer
        .issue_receipt(
            "sess-e2e-untrusted",
            1,
            receipt_ts,
            [0x99u8; 16],
            "bafk2-e2e-model",
            in_d,
            out_d,
            next_root,
        )
        .expect("emitir recibo de chave não confiável");
    let untrusted_resp = send_request(
        &authorized_kp,
        server_peer_id,
        remote_addr.clone(),
        &OmniNodeRequest::RouteInference {
            session_id: "sess-e2e-untrusted".to_string(),
            input_digest: in_d,
            output_digest: out_d,
            proof: AttestationProof::Afir(untrusted_receipt),
        },
    )
    .await
    .expect("RouteInference com chave não confiável");
    assert!(
        matches!(untrusted_resp, OmniNodeResponse::Error { .. }),
        "recibo de chave não confiável deveria ser rejeitado, obtido: {untrusted_resp:?}"
    );

    // 8. chain_len permanece em 1 após todas as rejeições.
    match send_request(
        &authorized_kp,
        server_peer_id,
        remote_addr,
        &OmniNodeRequest::ChainStatus,
    )
    .await
    .expect("ChainStatus final")
    {
        OmniNodeResponse::ChainStatus {
            inference_root,
            chain_len,
        } => {
            assert_eq!(chain_len, 1);
            assert_eq!(inference_root, candidate_root);
        }
        other => panic!("esperado OmniNodeResponse::ChainStatus, obtido: {other:?}"),
    }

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

#[tokio::test]
async fn omninode_binary_routes_trusted_afir_from_env_and_rejects_replay() {
    use arkhe_afir::AfirSigner;
    use arkhe_consensus_core::ValidatorRegistry;
    use arkhe_crypto::MlDsa65KeyPair;
    use arkhe_inference_router::{AttestationProof, ProvenanceRoute, VerifiedProofArtifact};
    use arkhe_openclaw::reputation::{AgentReputationTracker, ReputationStateSnapshot};
    use arkhe_p2p_guard::{ed25519_pubkey_from_keypair, StakeAdmissionConfig};
    use omninode_service::admission::AdmissionSnapshotFile;
    use omninode_service::libp2p_transport::{load_or_create_persistent_keypair, send_request};
    use omninode_service::server::{OmniNodeRequest, OmniNodeResponse};
    use std::collections::HashSet;

    let dir = unique_temp_dir("afir-env-replay-e2e");
    let db_path = dir.join("omninode_chunks.db");
    let identity_path = dir.join("omninode-identity.key");
    let snapshot_path = dir.join("admission_snapshot.cbor");
    let bin = env!("CARGO_BIN_EXE_omninode-service");

    let server_identity =
        load_or_create_persistent_keypair(&identity_path).expect("criar identidade do servidor");
    let server_peer_id = server_identity.public().to_peer_id();

    let authorized_kp = Libp2pKeypair::generate_ed25519();
    let authorized_pk =
        ed25519_pubkey_from_keypair(&authorized_kp).expect("chave pública Ed25519 autorizada");

    let mut tracker = AgentReputationTracker::with_policy(100_000, 1);
    tracker
        .enroll_validator(authorized_pk, 250_000, 1)
        .expect("inscrever validador autorizado")
        .record_successes(10);

    let mut registry = ValidatorRegistry::new();
    registry
        .onboard_bonded("val-authorized", authorized_pk, 250_000)
        .expect("registrar validador autorizado");

    let rep_snap =
        ReputationStateSnapshot::from_tracker(&tracker, &HashSet::new()).expect("snapshot");
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let admission_config = StakeAdmissionConfig {
        min_bonded_stake: 200_000,
        min_reputation_bps: 5_000,
        max_snapshot_age_secs: 300,
        max_snapshot_future_skew_secs: 30,
        current_epoch: 5,
    };

    let snap_file = AdmissionSnapshotFile {
        reputation_snapshot: rep_snap,
        validator_registry: Some(registry),
        captured_at_unix_secs: now_unix,
        expected_reputation_state_root: None,
        config: Some(admission_config),
    };
    let snap_bytes = snap_file
        .to_canonical_cbor()
        .expect("codificar snapshot em CBOR canônico");
    std::fs::write(&snapshot_path, &snap_bytes).expect("gravar snapshot de admissão");

    // 1. OMNINODE_TRUSTED_AFIR_KEYS_HEX malformado deve abortar fail-closed (exit 1).
    let bad_keys_status = Command::new(bin)
        .env("OMNINODE_STORAGE_PATH", &db_path)
        .env("OMNINODE_IDENTITY_KEY_PATH", &identity_path)
        .env("OMNINODE_BIND_ADDR", free_loopback_addr().to_string())
        .env("OMNINODE_HEALTH_ADDR", free_loopback_addr().to_string())
        .env("OMNINODE_ADMISSION_SNAPSHOT_PATH", &snapshot_path)
        .env("OMNINODE_TRUSTED_AFIR_KEYS_HEX", "deadbeef")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("executar omninode-service com OMNINODE_TRUSTED_AFIR_KEYS_HEX malformado");
    assert_eq!(
        bad_keys_status.code(),
        Some(1),
        "omninode-service deve abortar com código 1 quando OMNINODE_TRUSTED_AFIR_KEYS_HEX é malformado"
    );

    // 2. Inicia o binário real com duas chaves públicas ML-DSA-65 confiáveis separadas por vírgula.
    let trusted_signer_1 = AfirSigner::new(MlDsa65KeyPair::generate());
    let trusted_signer_2 = AfirSigner::new(MlDsa65KeyPair::generate());
    let untrusted_signer = AfirSigner::new(MlDsa65KeyPair::generate());

    let trusted_keys_hex = format!(
        "{}, {}",
        hex::encode(&trusted_signer_1.public_key().key_bytes),
        hex::encode(&trusted_signer_2.public_key().key_bytes),
    );

    let bind_addr = free_loopback_addr();
    let health_addr = free_loopback_addr();
    let remote_addr: omninode_service::Multiaddr =
        format!("/ip4/127.0.0.1/tcp/{}", bind_addr.port())
            .parse()
            .expect("multiaddr válido");

    let mut child = Command::new(bin)
        .arg("--allow-insecure-no-kya-handshake")
        .env("OMNINODE_STORAGE_PATH", &db_path)
        .env("OMNINODE_IDENTITY_KEY_PATH", &identity_path)
        .env("OMNINODE_BIND_ADDR", bind_addr.to_string())
        .env("OMNINODE_HEALTH_ADDR", health_addr.to_string())
        .env("OMNINODE_ADMISSION_SNAPSHOT_PATH", &snapshot_path)
        .env("OMNINODE_TRUSTED_AFIR_KEYS_HEX", &trusted_keys_hex)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("iniciar binário omninode-service com chaves AFiR confiáveis");

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut ready = false;
    while Instant::now() < deadline {
        if let Ok((200, _)) = http_get(health_addr, "/readyz").await {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        ready,
        "omninode-service não ficou pronto em /readyz com OMNINODE_TRUSTED_AFIR_KEYS_HEX válido"
    );

    let in_d1 = arkhe_core::hash_blake3(b"e2e-afir-prompt-1");
    let out_d1 = arkhe_core::hash_blake3(b"e2e-afir-completion-1");
    let session_id = "sess-e2e-afir-env";
    let reused_nonce = [0x11; 16];

    // 3. PreviewNextRoot e roteamento com a primeira chave confiável.
    let root_1 = match send_request(
        &authorized_kp,
        server_peer_id,
        remote_addr.clone(),
        &OmniNodeRequest::PreviewNextRoot {
            input_digest: in_d1,
            output_digest: out_d1,
        },
    )
    .await
    .expect("preview root 1")
    {
        OmniNodeResponse::NextRoot {
            inference_root,
            chain_len,
        } => {
            assert_eq!(chain_len, 0);
            inference_root
        }
        other => panic!("esperado NextRoot, obtido: {other:?}"),
    };

    let receipt_1 = trusted_signer_1
        .issue_receipt(
            session_id,
            1,
            now_unix,
            reused_nonce,
            "bafk2-e2e-model",
            in_d1,
            out_d1,
            root_1,
        )
        .expect("emitir recibo AFiR confiável 1");

    let routed_1 = send_request(
        &authorized_kp,
        server_peer_id,
        remote_addr.clone(),
        &OmniNodeRequest::RouteInference {
            session_id: session_id.to_string(),
            input_digest: in_d1,
            output_digest: out_d1,
            proof: AttestationProof::Afir(receipt_1.clone()),
        },
    )
    .await
    .expect("enviar RouteInference confiável 1");

    match routed_1 {
        OmniNodeResponse::Routed { envelope } => {
            assert_eq!(envelope.route, ProvenanceRoute::AfirDefault);
            assert_eq!(envelope.inference_root, root_1);
            assert_eq!(envelope.proof, VerifiedProofArtifact::Afir(receipt_1));
        }
        other => panic!("esperado OmniNodeResponse::Routed, obtido: {other:?}"),
    }

    // 4. Replay do mesmo (session_id, nonce) vinculado à próxima raiz candidata deve ser rejeitado
    //    pelo ReplayPolicy::default() sem mutar a cadeia.
    let in_d2 = arkhe_core::hash_blake3(b"e2e-afir-prompt-2");
    let out_d2 = arkhe_core::hash_blake3(b"e2e-afir-completion-2");
    let root_2 = match send_request(
        &authorized_kp,
        server_peer_id,
        remote_addr.clone(),
        &OmniNodeRequest::PreviewNextRoot {
            input_digest: in_d2,
            output_digest: out_d2,
        },
    )
    .await
    .expect("preview root 2")
    {
        OmniNodeResponse::NextRoot {
            inference_root,
            chain_len,
        } => {
            assert_eq!(chain_len, 1);
            inference_root
        }
        other => panic!("esperado NextRoot, obtido: {other:?}"),
    };

    let replayed_nonce_receipt = trusted_signer_1
        .issue_receipt(
            session_id,
            2,
            now_unix,
            reused_nonce,
            "bafk2-e2e-model",
            in_d2,
            out_d2,
            root_2,
        )
        .expect("emitir recibo AFiR com nonce reutilizado");

    let replay_resp = send_request(
        &authorized_kp,
        server_peer_id,
        remote_addr.clone(),
        &OmniNodeRequest::RouteInference {
            session_id: session_id.to_string(),
            input_digest: in_d2,
            output_digest: out_d2,
            proof: AttestationProof::Afir(replayed_nonce_receipt),
        },
    )
    .await
    .expect("enviar RouteInference com replay de nonce");

    match replay_resp {
        OmniNodeResponse::Error { message } => {
            assert!(
                message.contains("Nonce AFiR reutilizado"),
                "rejeição de replay deve originar do ReplayPolicy::default(), obtido: {message}"
            );
        }
        other => panic!("esperado erro de replay, obtido: {other:?}"),
    }

    // 5. Segunda chave confiável da lista separada por vírgulas com nonce inédito é aceita.
    let receipt_2 = trusted_signer_2
        .issue_receipt(
            session_id,
            2,
            now_unix,
            [0x22; 16],
            "bafk2-e2e-model",
            in_d2,
            out_d2,
            root_2,
        )
        .expect("emitir recibo AFiR confiável 2");

    let routed_2 = send_request(
        &authorized_kp,
        server_peer_id,
        remote_addr.clone(),
        &OmniNodeRequest::RouteInference {
            session_id: session_id.to_string(),
            input_digest: in_d2,
            output_digest: out_d2,
            proof: AttestationProof::Afir(receipt_2),
        },
    )
    .await
    .expect("enviar RouteInference confiável 2");
    match routed_2 {
        OmniNodeResponse::Routed { envelope } => {
            assert_eq!(envelope.route, ProvenanceRoute::AfirDefault);
            assert_eq!(envelope.inference_root, root_2);
        }
        other => panic!("esperado OmniNodeResponse::Routed para chave 2, obtido: {other:?}"),
    }

    // 6. Chave não confiável é rejeitada sem mutar a cadeia.
    let in_d3 = arkhe_core::hash_blake3(b"e2e-afir-prompt-3");
    let out_d3 = arkhe_core::hash_blake3(b"e2e-afir-completion-3");
    let root_3 = match send_request(
        &authorized_kp,
        server_peer_id,
        remote_addr.clone(),
        &OmniNodeRequest::PreviewNextRoot {
            input_digest: in_d3,
            output_digest: out_d3,
        },
    )
    .await
    .expect("preview root 3")
    {
        OmniNodeResponse::NextRoot {
            inference_root,
            chain_len,
        } => {
            assert_eq!(chain_len, 2);
            inference_root
        }
        other => panic!("esperado NextRoot, obtido: {other:?}"),
    };

    let untrusted_receipt = untrusted_signer
        .issue_receipt(
            session_id,
            3,
            now_unix,
            [0x33; 16],
            "bafk2-e2e-model",
            in_d3,
            out_d3,
            root_3,
        )
        .expect("emitir recibo AFiR não confiável");

    let untrusted_resp = send_request(
        &authorized_kp,
        server_peer_id,
        remote_addr.clone(),
        &OmniNodeRequest::RouteInference {
            session_id: session_id.to_string(),
            input_digest: in_d3,
            output_digest: out_d3,
            proof: AttestationProof::Afir(untrusted_receipt),
        },
    )
    .await
    .expect("enviar RouteInference não confiável");

    match untrusted_resp {
        OmniNodeResponse::Error { message } => {
            assert!(
                message.contains("chaves confiáveis"),
                "esperada rejeição por signatário não confiável, obtido: {message}"
            );
        }
        other => panic!("esperado erro de chave não confiável, obtido: {other:?}"),
    }

    let status = send_request(
        &authorized_kp,
        server_peer_id,
        remote_addr,
        &OmniNodeRequest::ChainStatus,
    )
    .await
    .expect("consultar ChainStatus final");
    match status {
        OmniNodeResponse::ChainStatus {
            inference_root,
            chain_len,
        } => {
            assert_eq!(chain_len, 2);
            assert_eq!(inference_root, root_2);
        }
        other => panic!("esperado ChainStatus, obtido: {other:?}"),
    }

    // 7. Encerra o processo com SIGTERM e valida código de saída 0.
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

#[tokio::test]
async fn omninode_persists_inference_chain_and_blocks_afir_replay_across_restart() {
    use arkhe_afir::AfirSigner;
    use arkhe_consensus_core::ValidatorRegistry;
    use arkhe_core::{from_canonical_cbor, to_canonical_cbor, Digest32};
    use arkhe_crypto::MlDsa65KeyPair;
    use arkhe_inference_router::{AttestationProof, ProvenanceRoute, VerifiedProofArtifact};
    use arkhe_openclaw::reputation::{AgentReputationTracker, ReputationStateSnapshot};
    use arkhe_p2p_guard::{ed25519_pubkey_from_keypair, StakeAdmissionConfig};
    use arkhe_spice::InferenceChain;
    use omninode_service::admission::AdmissionSnapshotFile;
    use omninode_service::libp2p_transport::{load_or_create_persistent_keypair, send_request};
    use omninode_service::server::{OmniNodeRequest, OmniNodeResponse};
    use std::collections::HashSet;

    let dir = unique_temp_dir("router-wal-restart-e2e");
    let db_path = dir.join("omninode_chunks.db");
    let identity_path = dir.join("omninode-identity.key");
    let snapshot_path = dir.join("admission_snapshot.cbor");
    let router_config_path = dir.join("router_config.json");
    let bin = env!("CARGO_BIN_EXE_omninode-service");

    let server_identity =
        load_or_create_persistent_keypair(&identity_path).expect("criar identidade do servidor");
    let server_peer_id = server_identity.public().to_peer_id();

    let authorized_kp = Libp2pKeypair::generate_ed25519();
    let authorized_pk =
        ed25519_pubkey_from_keypair(&authorized_kp).expect("chave pública Ed25519 autorizada");

    let mut tracker = AgentReputationTracker::with_policy(100_000, 1);
    tracker
        .enroll_validator(authorized_pk, 250_000, 1)
        .expect("inscrever validador autorizado")
        .record_successes(10);

    let mut registry = ValidatorRegistry::new();
    registry
        .onboard_bonded("val-authorized", authorized_pk, 250_000)
        .expect("registrar validador autorizado");

    let rep_snap =
        ReputationStateSnapshot::from_tracker(&tracker, &HashSet::new()).expect("snapshot");
    let pinned_root = rep_snap.reputation_state_root();
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let admission_config = StakeAdmissionConfig {
        min_bonded_stake: 200_000,
        min_reputation_bps: 5_000,
        max_snapshot_age_secs: 300,
        max_snapshot_future_skew_secs: 30,
        current_epoch: 5,
    };
    let snap_file = AdmissionSnapshotFile {
        reputation_snapshot: rep_snap,
        validator_registry: Some(registry),
        captured_at_unix_secs: now_unix,
        expected_reputation_state_root: Some(pinned_root),
        config: Some(admission_config),
    };
    std::fs::write(
        &snapshot_path,
        snap_file
            .to_canonical_cbor()
            .expect("codificar snapshot em CBOR canônico"),
    )
    .expect("gravar snapshot de admissão");

    let trusted_signer = AfirSigner::new(MlDsa65KeyPair::generate());
    let router_json = serde_json::json!({
        "trusted_afir_keys_hex": [hex::encode(&trusted_signer.public_key().key_bytes)]
    });
    std::fs::write(
        &router_config_path,
        serde_json::to_vec(&router_json).expect("serializar router_config"),
    )
    .expect("gravar router_config");

    let spawn_omninode = || {
        let bind_addr = free_loopback_addr();
        let health_addr = free_loopback_addr();
        let remote_addr: omninode_service::Multiaddr =
            format!("/ip4/127.0.0.1/tcp/{}", bind_addr.port())
                .parse()
                .expect("multiaddr válido");
        let child = Command::new(bin)
            .arg("--allow-insecure-no-kya-handshake")
            .env("OMNINODE_STORAGE_PATH", &db_path)
            .env("OMNINODE_IDENTITY_KEY_PATH", &identity_path)
            .env("OMNINODE_BIND_ADDR", bind_addr.to_string())
            .env("OMNINODE_HEALTH_ADDR", health_addr.to_string())
            .env("OMNINODE_ADMISSION_SNAPSHOT_PATH", &snapshot_path)
            .env("OMNINODE_ROUTER_CONFIG_PATH", &router_config_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("iniciar binário omninode-service");
        (child, health_addr, remote_addr)
    };

    // 1. Primeira execução: roteia recibo AFiR válido e encerra com SIGTERM.
    let (mut child_1, health_addr_1, remote_addr_1) = spawn_omninode();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut ready = false;
    while Instant::now() < deadline {
        if let Ok((200, _)) = http_get(health_addr_1, "/readyz").await {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        ready,
        "omninode-service (execução 1) não ficou pronto em /readyz"
    );

    let in_d = arkhe_core::hash_blake3(b"restart-afir-prompt-1");
    let out_d = arkhe_core::hash_blake3(b"restart-afir-completion-1");
    let session_id = "sess-wal-restart-1";
    let nonce_1 = [0x5au8; 16];

    let candidate_root = match send_request(
        &authorized_kp,
        server_peer_id,
        remote_addr_1.clone(),
        &OmniNodeRequest::PreviewNextRoot {
            input_digest: in_d,
            output_digest: out_d,
        },
    )
    .await
    .expect("PreviewNextRoot inicial")
    {
        OmniNodeResponse::NextRoot {
            inference_root,
            chain_len,
        } => {
            assert_eq!(chain_len, 0);
            inference_root
        }
        other => panic!("esperado NextRoot, obtido: {other:?}"),
    };

    let receipt_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let initial_receipt = trusted_signer
        .issue_receipt(
            session_id,
            1,
            receipt_ts,
            nonce_1,
            "bafk2-restart-model",
            in_d,
            out_d,
            candidate_root,
        )
        .expect("emitir recibo AFiR inicial");

    match send_request(
        &authorized_kp,
        server_peer_id,
        remote_addr_1.clone(),
        &OmniNodeRequest::RouteInference {
            session_id: session_id.to_string(),
            input_digest: in_d,
            output_digest: out_d,
            proof: AttestationProof::Afir(initial_receipt.clone()),
        },
    )
    .await
    .expect("RouteInference inicial")
    {
        OmniNodeResponse::Routed { envelope } => {
            assert_eq!(envelope.route, ProvenanceRoute::AfirDefault);
            assert_eq!(envelope.inference_root, candidate_root);
            assert_eq!(
                envelope.proof,
                VerifiedProofArtifact::Afir(initial_receipt.clone())
            );
        }
        other => panic!("esperado Routed, obtido: {other:?}"),
    }

    #[cfg(unix)]
    {
        let pid = child_1.id().to_string();
        let kill_status = Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .expect("enviar SIGTERM na execução 1");
        assert!(kill_status.success());

        let wait_deadline = Instant::now() + Duration::from_secs(10);
        let exit_status = loop {
            if let Some(status) = child_1.try_wait().expect("aguardar saída execução 1") {
                break status;
            }
            assert!(
                Instant::now() < wait_deadline,
                "omninode-service (execução 1) não encerrou após SIGTERM"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert_eq!(
            exit_status.code(),
            Some(0),
            "omninode-service (execução 1) deve sair com código 0 após SIGTERM"
        );
    }
    #[cfg(not(unix))]
    {
        let _ = child_1.kill();
        let _ = child_1.wait();
    }

    // 2. Segunda execução com o mesmo OMNINODE_STORAGE_PATH: valida restauração e bloqueio de replay.
    let (mut child_2, health_addr_2, remote_addr_2) = spawn_omninode();
    let deadline_2 = Instant::now() + Duration::from_secs(10);
    let mut ready_2 = false;
    while Instant::now() < deadline_2 {
        if let Ok((200, _)) = http_get(health_addr_2, "/readyz").await {
            ready_2 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        ready_2,
        "omninode-service (execução 2) não ficou pronto em /readyz"
    );

    match send_request(
        &authorized_kp,
        server_peer_id,
        remote_addr_2.clone(),
        &OmniNodeRequest::ChainStatus,
    )
    .await
    .expect("ChainStatus após reinício")
    {
        OmniNodeResponse::ChainStatus {
            inference_root,
            chain_len,
        } => {
            assert_eq!(
                chain_len, 1,
                "chain_len deve ser restaurado para 1 após reinício"
            );
            assert_eq!(
                inference_root, candidate_root,
                "inference_root deve ser preservado após reinício"
            );
        }
        other => panic!("esperado ChainStatus após reinício, obtido: {other:?}"),
    }

    // 2a. Reenvio do mesmo recibo AFiR após reinício deve ser rejeitado.
    let duplicate_after_restart = send_request(
        &authorized_kp,
        server_peer_id,
        remote_addr_2.clone(),
        &OmniNodeRequest::RouteInference {
            session_id: session_id.to_string(),
            input_digest: in_d,
            output_digest: out_d,
            proof: AttestationProof::Afir(initial_receipt),
        },
    )
    .await
    .expect("reenvio do mesmo recibo após reinício");
    assert!(
        matches!(duplicate_after_restart, OmniNodeResponse::Error { .. }),
        "reenvio do mesmo recibo após reinício deve ser rejeitado, obtido: {duplicate_after_restart:?}"
    );

    // 2b. Novo recibo vinculado à próxima raiz mas reutilizando (session_id, nonce_1) deve falhar por ReplayedNonce.
    let next_root = match send_request(
        &authorized_kp,
        server_peer_id,
        remote_addr_2.clone(),
        &OmniNodeRequest::PreviewNextRoot {
            input_digest: in_d,
            output_digest: out_d,
        },
    )
    .await
    .expect("PreviewNextRoot após reinício")
    {
        OmniNodeResponse::NextRoot {
            inference_root,
            chain_len,
        } => {
            assert_eq!(chain_len, 1);
            inference_root
        }
        other => panic!("esperado NextRoot, obtido: {other:?}"),
    };

    let replayed_nonce_receipt = trusted_signer
        .issue_receipt(
            session_id,
            2,
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            nonce_1,
            "bafk2-restart-model",
            in_d,
            out_d,
            next_root,
        )
        .expect("emitir recibo com nonce reutilizado após reinício");

    let replay_after_restart = send_request(
        &authorized_kp,
        server_peer_id,
        remote_addr_2.clone(),
        &OmniNodeRequest::RouteInference {
            session_id: session_id.to_string(),
            input_digest: in_d,
            output_digest: out_d,
            proof: AttestationProof::Afir(replayed_nonce_receipt),
        },
    )
    .await
    .expect("RouteInference com nonce reutilizado após reinício");
    match replay_after_restart {
        OmniNodeResponse::Error { message } => {
            assert!(
                message.contains("Nonce AFiR reutilizado"),
                "erro após reinício deve indicar ReplayedNonce, obtido: {message}"
            );
        }
        other => panic!("esperado erro ReplayedNonce após reinício, obtido: {other:?}"),
    }

    // 2c. Cadeia permanece inalterada em chain_len == 1.
    match send_request(
        &authorized_kp,
        server_peer_id,
        remote_addr_2,
        &OmniNodeRequest::ChainStatus,
    )
    .await
    .expect("ChainStatus final após rejeições")
    {
        OmniNodeResponse::ChainStatus {
            inference_root,
            chain_len,
        } => {
            assert_eq!(chain_len, 1);
            assert_eq!(inference_root, candidate_root);
        }
        other => panic!("esperado ChainStatus, obtido: {other:?}"),
    }

    #[cfg(unix)]
    {
        let pid = child_2.id().to_string();
        let kill_status = Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .expect("enviar SIGTERM na execução 2");
        assert!(kill_status.success());

        let wait_deadline = Instant::now() + Duration::from_secs(10);
        let exit_status = loop {
            if let Some(status) = child_2.try_wait().expect("aguardar saída execução 2") {
                break status;
            }
            assert!(
                Instant::now() < wait_deadline,
                "omninode-service (execução 2) não encerrou após SIGTERM"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert_eq!(
            exit_status.code(),
            Some(0),
            "omninode-service (execução 2) deve sair com código 0 após SIGTERM"
        );
    }
    #[cfg(not(unix))]
    {
        let _ = child_2.kill();
        let _ = child_2.wait();
    }

    // 3. Adultera step_hash da InferenceChain no SQLite WAL e exige startup fail-closed (exit 1).
    {
        let storage = ChunkStorage::open(&db_path).expect("abrir SQLite WAL para adulteração");
        let (chain_cbor, replay_cbor) = storage
            .load_router_state()
            .expect("carregar estado persistido")
            .expect("estado persistido deve existir");
        let chain: InferenceChain =
            from_canonical_cbor(&chain_cbor).expect("decodificar InferenceChain");
        let mut json = serde_json::to_value(&chain).expect("converter para JSON");
        json["steps"][0]["step_hash"] = serde_json::to_value(Digest32::ZERO).unwrap();
        let corrupted_chain: InferenceChain =
            serde_json::from_value(json).expect("reconstruir InferenceChain adulterada");
        let corrupted_cbor =
            to_canonical_cbor(&corrupted_chain).expect("codificar InferenceChain adulterada");
        storage
            .save_router_state(&corrupted_cbor, &replay_cbor)
            .expect("gravar InferenceChain adulterada");
    }

    let corrupted_status = Command::new(bin)
        .env("OMNINODE_STORAGE_PATH", &db_path)
        .env("OMNINODE_IDENTITY_KEY_PATH", &identity_path)
        .env("OMNINODE_BIND_ADDR", free_loopback_addr().to_string())
        .env("OMNINODE_HEALTH_ADDR", free_loopback_addr().to_string())
        .env("OMNINODE_ADMISSION_SNAPSHOT_PATH", &snapshot_path)
        .env("OMNINODE_ROUTER_CONFIG_PATH", &router_config_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("executar omninode-service com InferenceChain adulterada");
    assert_eq!(
        corrupted_status.code(),
        Some(1),
        "omninode-service deve abortar com código 1 (fail-closed) quando InferenceChain persistida está adulterada"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn omninode_rejects_permissive_identity_keyfile_and_creates_0600_atomically() {
    let dir = unique_temp_dir("identity-keyfile-custody");
    let db_path = dir.join("omninode_chunks.db");
    let bin = env!("CARGO_BIN_EXE_omninode-service");

    // 1. Em Unix, arquivo de identidade existente com permissão 0644 deve ser rejeitado fail-closed (exit 1).
    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let permissive_key_path = dir.join("permissive-identity.key");
        let kp = Libp2pKeypair::generate_ed25519();
        let encoded = kp
            .to_protobuf_encoding()
            .expect("codificar chave Ed25519 em protobuf");
        std::fs::write(&permissive_key_path, &encoded).expect("gravar chave de teste");
        std::fs::set_permissions(&permissive_key_path, std::fs::Permissions::from_mode(0o644))
            .expect("definir permissão 0644");

        let mut permissive_child = Command::new(bin)
            .env("OMNINODE_STORAGE_PATH", &db_path)
            .env("OMNINODE_IDENTITY_KEY_PATH", &permissive_key_path)
            .env("OMNINODE_BIND_ADDR", free_loopback_addr().to_string())
            .env("OMNINODE_HEALTH_ADDR", free_loopback_addr().to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("iniciar omninode-service com chave 0644");

        let deadline = Instant::now() + Duration::from_secs(5);
        let permissive_status = loop {
            if let Some(status) = permissive_child
                .try_wait()
                .expect("consultar saída do omninode-service com chave 0644")
            {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = permissive_child.kill();
                let _ = permissive_child.wait();
                panic!(
                    "omninode-service deveria rejeitar arquivo de identidade 0644 (fail-closed), mas permaneceu em execução"
                );
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        };
        assert_eq!(
            permissive_status.code(),
            Some(1),
            "omninode-service deve abortar com código 1 para chave de identidade 0644"
        );

        // 2. Symlink apontando para chave 0600 também deve ser rejeitado fail-closed (exit 1).
        let target_key_path = dir.join("target-0600-identity.key");
        std::fs::write(&target_key_path, &encoded).expect("gravar chave alvo 0600");
        std::fs::set_permissions(&target_key_path, std::fs::Permissions::from_mode(0o600))
            .expect("definir permissão 0600 no alvo");
        let symlink_key_path = dir.join("symlink-identity.key");
        symlink(&target_key_path, &symlink_key_path).expect("criar symlink de identidade");

        let mut symlink_child = Command::new(bin)
            .env("OMNINODE_STORAGE_PATH", &db_path)
            .env("OMNINODE_IDENTITY_KEY_PATH", &symlink_key_path)
            .env("OMNINODE_BIND_ADDR", free_loopback_addr().to_string())
            .env("OMNINODE_HEALTH_ADDR", free_loopback_addr().to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("iniciar omninode-service com symlink de identidade");

        let symlink_deadline = Instant::now() + Duration::from_secs(5);
        let symlink_status = loop {
            if let Some(status) = symlink_child
                .try_wait()
                .expect("consultar saída do omninode-service com symlink")
            {
                break status;
            }
            if Instant::now() >= symlink_deadline {
                let _ = symlink_child.kill();
                let _ = symlink_child.wait();
                panic!(
                    "omninode-service deveria rejeitar symlink de identidade (fail-closed), mas permaneceu em execução"
                );
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        };
        assert_eq!(
            symlink_status.code(),
            Some(1),
            "omninode-service deve abortar com código 1 para symlink de identidade"
        );
    }

    // 3. Quando criada do zero, a chave de identidade deve ser persistida em modo 0600 e reutilizável no reinício.
    let fresh_key_path = dir.join("fresh-identity.key");
    let bind_addr = free_loopback_addr();
    let health_addr = free_loopback_addr();
    let mut child = Command::new(bin)
        .arg("--allow-insecure-no-kya-handshake")
        .env("OMNINODE_STORAGE_PATH", &db_path)
        .env("OMNINODE_IDENTITY_KEY_PATH", &fresh_key_path)
        .env("OMNINODE_BIND_ADDR", bind_addr.to_string())
        .env("OMNINODE_HEALTH_ADDR", health_addr.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("iniciar omninode-service criando chave do zero");

    let ready_deadline = Instant::now() + Duration::from_secs(10);
    let mut ready = false;
    while Instant::now() < ready_deadline {
        if let Ok((200, _)) = http_get(health_addr, "/readyz").await {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        ready,
        "omninode-service não ficou pronto em /readyz ao criar chave do zero"
    );

    let sym_meta = std::fs::symlink_metadata(&fresh_key_path)
        .expect("ler metadados da chave de identidade recém-criada");
    assert!(
        !sym_meta.file_type().is_symlink(),
        "chave de identidade criada não deve ser symlink"
    );
    assert!(
        sym_meta.file_type().is_file(),
        "chave de identidade criada deve ser arquivo regular"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = sym_meta.permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "chave de identidade criada do zero deve possuir permissão estrita 0600, obtido {mode:o}"
        );
    }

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
                .expect("aguardar saída do omninode-service")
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
