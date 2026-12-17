use arkhe_health_agent::{
    cache::spawn_probe_runner,
    config::{AgentConfig, ProbeScope, ProbeSpec, ProbeTarget},
    probers::{build_probers, ProbeOutcome, Prober},
    server::{router, AppState, HealthResponse},
};
use async_trait::async_trait;
use axum::{routing::get, Router};
use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::watch,
};

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

async fn spawn_agent_http(
    cfg: AgentConfig,
) -> (
    String,
    watch::Sender<bool>,
    tokio::task::JoinHandle<()>,
    tokio::task::JoinHandle<()>,
) {
    let probers = build_probers(&cfg.probes).expect("build probers");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (snapshot_rx, runner_handle) =
        spawn_probe_runner(probers, cfg.probe_interval(), shutdown_rx).await;

    let app = router(AppState {
        service: cfg.service,
        snapshot_rx,
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (
        format!("http://{addr}"),
        shutdown_tx,
        runner_handle,
        server_handle,
    )
}

/// Servidor mock minimo do protocolo de fio PostgreSQL v3 que aceita `SELECT 1`.
async fn handle_mock_pg_conn(mut sock: TcpStream) {
    // 1. Le StartupMessage (4 bytes tamanho + payload).
    let mut len_buf = [0u8; 4];
    if sock.read_exact(&mut len_buf).await.is_err() {
        return;
    }
    let msg_len = u32::from_be_bytes(len_buf) as usize;
    if !(8..=65536).contains(&msg_len) {
        return;
    }
    let mut body = vec![0u8; msg_len - 4];
    if sock.read_exact(&mut body).await.is_err() {
        return;
    }

    // 2. Responde AuthenticationOk ('R', len=8, status=0) + ReadyForQuery ('Z', len=5, 'I').
    let auth_ok: [u8; 9] = [b'R', 0, 0, 0, 8, 0, 0, 0, 0];
    let ready: [u8; 6] = [b'Z', 0, 0, 0, 5, b'I'];
    if sock.write_all(&auth_ok).await.is_err() || sock.write_all(&ready).await.is_err() {
        return;
    }

    // 3. Loop simples para mensagens Query ('Q').
    loop {
        let mut tag = [0u8; 1];
        if sock.read_exact(&mut tag).await.is_err() {
            break;
        }
        let mut qlen_buf = [0u8; 4];
        if sock.read_exact(&mut qlen_buf).await.is_err() {
            break;
        }
        let qlen = u32::from_be_bytes(qlen_buf) as usize;
        if !(4..=65536).contains(&qlen) {
            break;
        }
        let mut qbody = vec![0u8; qlen - 4];
        if sock.read_exact(&mut qbody).await.is_err() {
            break;
        }
        match tag[0] {
            b'Q' => {
                // CommandComplete ('C', len=13, "SELECT 1\0") + ReadyForQuery ('Z', len=5, 'I').
                let cmd_tag = b"SELECT 1\0";
                let mut resp = Vec::new();
                resp.push(b'C');
                resp.extend_from_slice(&((4 + cmd_tag.len()) as u32).to_be_bytes());
                resp.extend_from_slice(cmd_tag);
                resp.extend_from_slice(&ready);
                if sock.write_all(&resp).await.is_err() {
                    break;
                }
            }
            b'X' => break,
            _ => break,
        }
    }
}

#[tokio::test]
async fn http_tcp_and_heartbeat_probes_transition_to_503_when_stale() {
    // 1. Sobe servico HTTP alvo.
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_app = Router::new().route("/health", get(|| async { "OK" }));
    let upstream_handle = tokio::spawn(async move {
        let _ = axum::serve(upstream_listener, upstream_app).await;
    });

    // 2. Cria arquivo de heartbeat fresco.
    let dir = tempfile::tempdir().unwrap();
    let hb_path = dir.path().join("worker.heartbeat");
    std::fs::write(&hb_path, format!("{}\n", unix_now_secs())).unwrap();

    let cfg = AgentConfig {
        service: "arkhe-ask".into(),
        listen: "127.0.0.1:0".into(),
        probe_interval_ms: 150,
        shutdown_grace_ms: 0,
        probes: vec![
            ProbeSpec {
                name: "http-endpoint".into(),
                scope: ProbeScope::Both,
                timeout_ms: 1000,
                target: ProbeTarget::Http {
                    url: format!("http://{upstream_addr}/health"),
                    method: "GET".into(),
                    expected_status_min: 200,
                    expected_status_max: 299,
                    expected_body_contains: Some("OK".into()),
                    required_components: vec![],
                },
            },
            ProbeSpec {
                name: "tcp-port".into(),
                scope: ProbeScope::Readiness,
                timeout_ms: 1000,
                target: ProbeTarget::Tcp {
                    address: upstream_addr.to_string(),
                },
            },
            ProbeSpec {
                name: "worker-heartbeat".into(),
                scope: ProbeScope::Readiness,
                timeout_ms: 1000,
                target: ProbeTarget::Heartbeat {
                    path: hb_path.display().to_string(),
                    max_age_secs: 5,
                },
            },
        ],
    };

    let (base_url, shutdown_tx, runner_handle, server_handle) = spawn_agent_http(cfg).await;
    let client = reqwest::Client::new();

    // Inicialmente saudavel (HTTP 200).
    let res = client
        .get(format!("{base_url}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let body: HealthResponse = serde_json::from_str(&res.text().await.unwrap()).unwrap();
    assert_eq!(body.status, "ok");
    assert_eq!(body.checks.len(), 3);
    assert!(body.checks.iter().all(|c| c.ok));

    // Torna o heartbeat obsoleto (30s no passado, limite 5s).
    std::fs::write(&hb_path, format!("{}\n", unix_now_secs() - 30)).unwrap();

    // Aguarda um ciclo de sondagem (150ms + folga).
    tokio::time::sleep(Duration::from_millis(250)).await;

    let res = client
        .get(format!("{base_url}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 503);
    let body: HealthResponse = serde_json::from_str(&res.text().await.unwrap()).unwrap();
    assert_eq!(body.status, "not_ready");
    let hb = body
        .checks
        .iter()
        .find(|c| c.name == "worker-heartbeat")
        .unwrap();
    assert!(!hb.ok);

    // /healthz ainda responde 200 porque apenas http-endpoint e liveness.
    let live = client
        .get(format!("{base_url}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(live.status(), 200);

    let _ = shutdown_tx.send(true);
    let _ = runner_handle.await;
    server_handle.abort();
    upstream_handle.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn unix_socket_ping_probe_detects_ipc_daemon_availability() {
    use tokio::net::UnixListener;

    let dir = tempfile::tempdir().unwrap();
    let sock_path = dir.path().join("broker.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();

    let ipc_handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (read_half, mut write_half) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                let mut line = String::new();
                if reader.read_line(&mut line).await.is_ok() && line.contains("status") {
                    let _ = write_half
                        .write_all(b"{\"ok\":true,\"engaged\":false}\n")
                        .await;
                }
            });
        }
    });

    let cfg = AgentConfig {
        service: "arkhe-broker-daemon".into(),
        listen: "127.0.0.1:0".into(),
        probe_interval_ms: 150,
        shutdown_grace_ms: 0,
        probes: vec![ProbeSpec {
            name: "broker-ipc".into(),
            scope: ProbeScope::Both,
            timeout_ms: 1000,
            target: ProbeTarget::Unix {
                path: sock_path.display().to_string(),
                payload: Some(r#"{"command":"status"}"#.into()),
                expected_response_contains: Some(r#""ok":true"#.into()),
                required_components: vec![],
            },
        }],
    };

    let (base_url, shutdown_tx, runner_handle, server_handle) = spawn_agent_http(cfg).await;
    let client = reqwest::Client::new();

    let res = client
        .get(format!("{base_url}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);

    // Derruba o daemon Unix-IPC e remove o socket.
    ipc_handle.abort();
    let _ = std::fs::remove_file(&sock_path);
    tokio::time::sleep(Duration::from_millis(250)).await;

    let res = client
        .get(format!("{base_url}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 503);
    let live = client
        .get(format!("{base_url}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(live.status(), 503);

    let _ = shutdown_tx.send(true);
    let _ = runner_handle.await;
    server_handle.abort();
}

#[tokio::test]
async fn postgres_probe_transitions_to_503_within_one_interval_when_db_stops() {
    let pg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pg_addr = pg_listener.local_addr().unwrap();
    let (pg_stop_tx, mut pg_stop_rx) = watch::channel(false);

    let pg_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = pg_stop_rx.changed() => {
                    if *pg_stop_rx.borrow() {
                        break;
                    }
                }
                accepted = pg_listener.accept() => {
                    if let Ok((sock, _)) = accepted {
                        tokio::spawn(handle_mock_pg_conn(sock));
                    }
                }
            }
        }
    });

    let dsn = format!(
        "postgres://arkhe_health_ro:readonly-secret@127.0.0.1:{}/arkhe",
        pg_addr.port()
    );
    let cfg = AgentConfig {
        service: "arkhe-runtime".into(),
        listen: "127.0.0.1:0".into(),
        probe_interval_ms: 150,
        shutdown_grace_ms: 0,
        probes: vec![ProbeSpec {
            name: "postgres-ro".into(),
            scope: ProbeScope::Readiness,
            timeout_ms: 1000,
            target: ProbeTarget::Postgres {
                dsn: Some(dsn),
                dsn_env: None,
                query: "SELECT 1".into(),
            },
        }],
    };

    let (base_url, shutdown_tx, runner_handle, server_handle) = spawn_agent_http(cfg).await;
    let client = reqwest::Client::new();

    // Com PostgreSQL ativo -> 200 OK.
    let res = client
        .get(format!("{base_url}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let body_text = res.text().await.unwrap();
    assert!(!body_text.contains("readonly-secret"));

    // Para o PostgreSQL mock e fecha o listener.
    let _ = pg_stop_tx.send(true);
    let _ = pg_handle.await;

    // Aguarda um ciclo de sondagem.
    tokio::time::sleep(Duration::from_millis(250)).await;

    let res = client
        .get(format!("{base_url}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 503);
    let body_text = res.text().await.unwrap();
    // Garante que credenciais nunca vazam na resposta de erro.
    assert!(!body_text.contains("readonly-secret"));

    let _ = shutdown_tx.send(true);
    let _ = runner_handle.await;
    server_handle.abort();
}

struct CountingProber {
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl Prober for CountingProber {
    fn name(&self) -> &str {
        "counting-probe"
    }

    fn kind(&self) -> &'static str {
        "custom"
    }

    fn scope(&self) -> ProbeScope {
        ProbeScope::Readiness
    }

    fn timeout(&self) -> Duration {
        Duration::from_secs(1)
    }

    async fn check(&self) -> ProbeOutcome {
        self.calls.fetch_add(1, Ordering::SeqCst);
        ProbeOutcome::ok("ok")
    }
}

#[tokio::test]
async fn caches_probe_results_across_frequent_scrapes_and_handles_graceful_drain() {
    let calls = Arc::new(AtomicUsize::new(0));
    let probers: Vec<Arc<dyn Prober>> = vec![Arc::new(CountingProber {
        calls: Arc::clone(&calls),
    })];
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (snapshot_rx, runner_handle) =
        spawn_probe_runner(probers, Duration::from_secs(10), shutdown_rx).await;

    let app = router(AppState {
        service: "cached-service".into(),
        snapshot_rx,
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::new();
    for _ in 0..10 {
        let res = client
            .get(format!("http://{addr}/readyz"))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
    }

    // 10 scrapes consecutivos executaram a sonda apenas 1 vez (cache efetivo).
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Durante encerramento gracioso: /readyz -> 503 (draining), /healthz -> 200 (draining).
    let _ = shutdown_tx.send(true);
    let _ = runner_handle.await;

    let ready = client
        .get(format!("http://{addr}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(ready.status(), 503);
    let live = client
        .get(format!("http://{addr}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(live.status(), 200);

    server_handle.abort();
}

#[test]
fn validates_all_four_standardized_service_manifests() {
    let examples_dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ops/health-agent/examples");
    let expected = [
        ("arkhe-custody-probes.toml", "arkhe-custody", 3usize),
        (
            "arkhe-anchor-gateway-probes.toml",
            "arkhe-anchor-gateway",
            2usize,
        ),
        (
            "arkhe-attestation-daemon-probes.toml",
            "arkhe-attestation-daemon",
            1usize,
        ),
        (
            "arkhe-jules-safety-sidecar-probes.toml",
            "arkhe-jules-safety-sidecar",
            1usize,
        ),
    ];

    for (file, service, probe_count) in expected {
        let path = examples_dir.join(file);
        let cfg = AgentConfig::load_from_path(&path)
            .unwrap_or_else(|e| panic!("manifesto {file} deve ser valido: {e}"));
        assert_eq!(cfg.service, service);
        assert_eq!(cfg.probes.len(), probe_count);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn unix_ipc_and_http_service_manifests_return_503_when_targets_fail() {
    let dir = tempfile::tempdir().unwrap();
    let missing_sock = dir.path().join("nonexistent-sidecar.sock");

    let cfg = AgentConfig {
        service: "arkhe-jules-safety-sidecar".into(),
        listen: "127.0.0.1:0".into(),
        probe_interval_ms: 150,
        shutdown_grace_ms: 100,
        probes: vec![ProbeSpec {
            name: "safety-sidecar-ipc-health".into(),
            scope: ProbeScope::Both,
            timeout_ms: 300,
            target: ProbeTarget::Unix {
                path: missing_sock.to_string_lossy().into_owned(),
                payload: Some(r#"{"command":"health"}"#.into()),
                expected_response_contains: Some(r#""ready":true"#.into()),
                required_components: vec![],
            },
        }],
    };
    cfg.validate().unwrap();

    let (base_url, shutdown_tx, runner_handle, server_handle) = spawn_agent_http(cfg).await;
    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{base_url}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 503);
    let body: HealthResponse = serde_json::from_str(&resp.text().await.unwrap()).unwrap();
    assert_eq!(body.service, "arkhe-jules-safety-sidecar");
    assert_eq!(body.status, "not_ready");

    let _ = shutdown_tx.send(true);
    let _ = runner_handle.await;
    server_handle.abort();
}

#[tokio::test]
async fn probe_fails_when_required_component_missing_from_readyz_json() {
    use std::sync::RwLock;

    let body_state = Arc::new(RwLock::new(
        serde_json::json!({
            "service": "arkhe-ai-mcp",
            "status": "ready",
            "ready": true,
            "components": {
                "json_rpc": "ready"
            }
        })
        .to_string(),
    ));
    let state_for_route = Arc::clone(&body_state);
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_app = Router::new().route(
        "/readyz",
        get(move || {
            let state = Arc::clone(&state_for_route);
            async move { state.read().unwrap().clone() }
        }),
    );
    let upstream_handle = tokio::spawn(async move {
        let _ = axum::serve(upstream_listener, upstream_app).await;
    });

    let manifest = format!(
        r#"
service = "arkhe-os-stack"
listen = "127.0.0.1:0"
probe_interval_ms = 120
shutdown_grace_ms = 0

[[probes]]
name = "arkhe-mcp-readiness"
type = "http"
scope = "readiness"
url = "http://{upstream_addr}/readyz"
expected_status_min = 200
expected_status_max = 299
required_components = ["mcp_auth_token"]
timeout_ms = 1000
"#
    );
    let cfg = AgentConfig::parse_toml(&manifest).expect("manifesto TOML válido");
    cfg.validate().expect("configuração válida");

    let (base_url, shutdown_tx, runner_handle, server_handle) = spawn_agent_http(cfg).await;
    let client = reqwest::Client::new();

    // 1. Mesmo com HTTP 200 e ready=true, ausência de `mcp_auth_token` falha a sonda (HTTP 503).
    let res = client
        .get(format!("{base_url}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 503);
    let resp_body: HealthResponse = serde_json::from_str(&res.text().await.unwrap()).unwrap();
    assert_eq!(resp_body.status, "not_ready");
    assert!(!resp_body.checks[0].ok);
    assert!(resp_body.checks[0].detail.contains("mcp_auth_token"));

    // 2. Componente presente mas `unavailable` também deve falhar (HTTP 503).
    *body_state.write().unwrap() = serde_json::json!({
        "service": "arkhe-ai-mcp",
        "status": "ready",
        "ready": true,
        "components": {
            "json_rpc": "ready",
            "mcp_auth_token": "unavailable"
        }
    })
    .to_string();
    tokio::time::sleep(Duration::from_millis(220)).await;
    let res = client
        .get(format!("{base_url}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 503);

    // 3. Quando `mcp_auth_token` está `ready`, o agente reporta HTTP 200.
    *body_state.write().unwrap() = serde_json::json!({
        "service": "arkhe-ai-mcp",
        "status": "ready",
        "ready": true,
        "components": {
            "json_rpc": "ready",
            "mcp_auth_token": "ready"
        }
    })
    .to_string();
    tokio::time::sleep(Duration::from_millis(220)).await;
    let res = client
        .get(format!("{base_url}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let ok_body: HealthResponse = serde_json::from_str(&res.text().await.unwrap()).unwrap();
    assert_eq!(ok_body.status, "ok");
    assert!(ok_body.checks[0].ok);

    let _ = shutdown_tx.send(true);
    let _ = runner_handle.await;
    server_handle.abort();
    upstream_handle.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn unix_ipc_probe_fails_when_required_component_missing_or_unavailable() {
    use std::sync::RwLock;
    use tokio::net::UnixListener;

    let dir = tempfile::tempdir().unwrap();
    let sock_path = dir.path().join("sidecar.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();

    let resp_state = Arc::new(RwLock::new(
        r#"{"service":"arkhe-jules-safety-sidecar","alive":true,"ready":true,"status":"ready","components":{"classifier":"ready"}}"#.to_string(),
    ));
    let state_for_ipc = Arc::clone(&resp_state);
    let ipc_handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let state = Arc::clone(&state_for_ipc);
            tokio::spawn(async move {
                let (read_half, mut write_half) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                let mut line = String::new();
                if reader.read_line(&mut line).await.is_ok() {
                    let payload = format!("{}\n", state.read().unwrap());
                    let _ = write_half.write_all(payload.as_bytes()).await;
                }
            });
        }
    });

    let cfg = AgentConfig {
        service: "arkhe-jules-safety-sidecar".into(),
        listen: "127.0.0.1:0".into(),
        probe_interval_ms: 120,
        shutdown_grace_ms: 0,
        probes: vec![ProbeSpec {
            name: "safety-sidecar-ipc-health".into(),
            scope: ProbeScope::Readiness,
            timeout_ms: 1000,
            target: ProbeTarget::Unix {
                path: sock_path.display().to_string(),
                payload: Some(r#"{"command":"health"}"#.into()),
                expected_response_contains: Some(r#""ready":true"#.into()),
                required_components: vec!["safety_epoch_lease".into()],
            },
        }],
    };
    cfg.validate().unwrap();

    let (base_url, shutdown_tx, runner_handle, server_handle) = spawn_agent_http(cfg).await;
    let client = reqwest::Client::new();

    // Ausência de safety_epoch_lease -> 503.
    let res = client
        .get(format!("{base_url}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 503);

    // Quando safety_epoch_lease está ready -> 200.
    *resp_state.write().unwrap() =
        r#"{"service":"arkhe-jules-safety-sidecar","alive":true,"ready":true,"status":"ready","components":{"classifier":"ready","safety_epoch_lease":"ready"}}"#.to_string();
    tokio::time::sleep(Duration::from_millis(220)).await;
    let res = client
        .get(format!("{base_url}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);

    let _ = shutdown_tx.send(true);
    let _ = runner_handle.await;
    server_handle.abort();
    ipc_handle.abort();
}
