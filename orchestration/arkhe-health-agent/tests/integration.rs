use arkhe_health_agent::{
    cache::{spawn_probe_runner, PROBE_ABORTED_DETAIL},
    config::{AgentConfig, ProbeScope, ProbeSpec, ProbeTarget},
    probers::{
        build_probers, ProbeOutcome, Prober, MAX_HEARTBEAT_FILE_BYTES, MAX_HTTP_PROBE_BODY_BYTES,
        MAX_UNIX_PROBE_RESPONSE_BYTES,
    },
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
                    max_future_skew_secs: 5,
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

#[tokio::test]
async fn heartbeat_probe_transitions_to_503_on_oversized_corrupted_and_future_payloads() {
    let dir = tempfile::tempdir().unwrap();
    let hb_path = dir.path().join("worker.heartbeat");
    std::fs::write(&hb_path, format!("{}\n", unix_now_secs())).unwrap();

    let cfg = AgentConfig {
        service: "heartbeat-fail-closed-check".into(),
        listen: "127.0.0.1:0".into(),
        probe_interval_ms: 100,
        shutdown_grace_ms: 0,
        probes: vec![ProbeSpec {
            name: "worker-heartbeat".into(),
            scope: ProbeScope::Readiness,
            timeout_ms: 1000,
            target: ProbeTarget::Heartbeat {
                path: hb_path.display().to_string(),
                max_age_secs: 5,
                max_future_skew_secs: 5,
            },
        }],
    };

    let (base_url, shutdown_tx, runner_handle, server_handle) = spawn_agent_http(cfg).await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. Timestamp fresco -> 200 OK.
    let res = client
        .get(format!("{base_url}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let body: HealthResponse = serde_json::from_str(&res.text().await.unwrap()).unwrap();
    assert_eq!(body.status, "ok");
    assert!(body.checks[0].ok);

    // 2. Arquivo vazio atualizado via touch -> fallback para mtime -> 200 OK.
    std::fs::write(&hb_path, "").unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let res = client
        .get(format!("{base_url}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let body: HealthResponse = serde_json::from_str(&res.text().await.unwrap()).unwrap();
    assert_eq!(body.status, "ok");
    assert!(body.checks[0].ok);

    // 3. Arquivo maior que MAX_HEARTBEAT_FILE_BYTES (mesmo com timestamp valido no prefixo) -> 503.
    let oversized = format!(
        "{}{}",
        unix_now_secs(),
        " ".repeat(MAX_HEARTBEAT_FILE_BYTES + 1)
    );
    std::fs::write(&hb_path, oversized).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let res = client
        .get(format!("{base_url}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 503);
    let body: HealthResponse = serde_json::from_str(&res.text().await.unwrap()).unwrap();
    assert_eq!(body.status, "not_ready");
    assert!(!body.checks[0].ok);

    // 4. Conteudo nao-vazio invalido (corrompido) -> 503 (nao pode mascarar com mtime).
    std::fs::write(&hb_path, "corrupted-not-a-ts").unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let res = client
        .get(format!("{base_url}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 503);
    let body: HealthResponse = serde_json::from_str(&res.text().await.unwrap()).unwrap();
    assert_eq!(body.status, "not_ready");
    assert!(!body.checks[0].ok);

    // 5. Timestamp futuro alem da tolerancia de NTP -> 503.
    std::fs::write(&hb_path, format!("{}\n", unix_now_secs() + 600)).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let res = client
        .get(format!("{base_url}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 503);
    let body: HealthResponse = serde_json::from_str(&res.text().await.unwrap()).unwrap();
    assert_eq!(body.status, "not_ready");
    assert!(!body.checks[0].ok);

    let _ = shutdown_tx.send(true);
    let _ = runner_handle.await;
    server_handle.abort();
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
async fn http_probe_rejects_oversized_body_and_redirects_fail_closed() {
    use axum::http::{header, StatusCode};

    // 1. Upstream HTTP que retorna 302 -> /ok (onde /ok retorna 200 "OK")
    //    e /oversized que retorna corpo > 64 KiB contendo "OK".
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_app = Router::new()
        .route(
            "/redirect",
            get(|| async { (StatusCode::FOUND, [(header::LOCATION, "/ok")]) }),
        )
        .route("/ok", get(|| async { "OK" }))
        .route(
            "/oversized",
            get(|| async { format!("OK{}", "A".repeat(MAX_HTTP_PROBE_BODY_BYTES)) }),
        );
    let upstream_handle = tokio::spawn(async move {
        let _ = axum::serve(upstream_listener, upstream_app).await;
    });

    // 2. Upstream HTTP com Transfer-Encoding: chunked (sem Content-Length) enviando > 64 KiB.
    let chunked_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let chunked_addr = chunked_listener.local_addr().unwrap();
    let chunked_handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = chunked_listener.accept().await {
            tokio::spawn(async move {
                let mut req_buf = [0u8; 1024];
                let _ = sock.read(&mut req_buf).await;
                let header = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
                if sock.write_all(header).await.is_err() {
                    return;
                }
                let first_chunk = b"2\r\nOK\r\n";
                if sock.write_all(first_chunk).await.is_err() {
                    return;
                }
                let block = vec![b'B'; 4096];
                let block_header = format!("{:x}\r\n", block.len());
                let blocks = (MAX_HTTP_PROBE_BODY_BYTES / block.len()) + 2;
                for _ in 0..blocks {
                    if sock.write_all(block_header.as_bytes()).await.is_err()
                        || sock.write_all(&block).await.is_err()
                        || sock.write_all(b"\r\n").await.is_err()
                    {
                        return;
                    }
                }
                let _ = sock.write_all(b"0\r\n\r\n").await;
            });
        }
    });

    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // Caso A: redirecionamento 302 -> /ok deve ser rejeitado (fail-closed -> /readyz 503).
    let redirect_cfg = AgentConfig {
        service: "http-redirect-check".into(),
        listen: "127.0.0.1:0".into(),
        probe_interval_ms: 150,
        shutdown_grace_ms: 0,
        probes: vec![ProbeSpec {
            name: "http-redirect".into(),
            scope: ProbeScope::Readiness,
            timeout_ms: 1000,
            target: ProbeTarget::Http {
                url: format!("http://{upstream_addr}/redirect"),
                method: "GET".into(),
                expected_status_min: 200,
                expected_status_max: 299,
                expected_body_contains: Some("OK".into()),
            },
        }],
    };
    let (redirect_base_url, redirect_shutdown, redirect_runner, redirect_server) =
        spawn_agent_http(redirect_cfg).await;
    let res = client
        .get(format!("{redirect_base_url}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 503);
    let body: HealthResponse = serde_json::from_str(&res.text().await.unwrap()).unwrap();
    assert_eq!(body.status, "not_ready");
    assert!(!body.checks[0].ok);
    let _ = redirect_shutdown.send(true);
    let _ = redirect_runner.await;
    redirect_server.abort();

    // Caso B: corpo > 64 KiB com Content-Length e expected_body_contains deve falhar (/readyz 503).
    let oversized_cfg = AgentConfig {
        service: "http-oversized-check".into(),
        listen: "127.0.0.1:0".into(),
        probe_interval_ms: 150,
        shutdown_grace_ms: 0,
        probes: vec![
            ProbeSpec {
                name: "http-oversized-cl".into(),
                scope: ProbeScope::Readiness,
                timeout_ms: 1000,
                target: ProbeTarget::Http {
                    url: format!("http://{upstream_addr}/oversized"),
                    method: "GET".into(),
                    expected_status_min: 200,
                    expected_status_max: 299,
                    expected_body_contains: Some("OK".into()),
                },
            },
            ProbeSpec {
                name: "http-oversized-chunked".into(),
                scope: ProbeScope::Readiness,
                timeout_ms: 1000,
                target: ProbeTarget::Http {
                    url: format!("http://{chunked_addr}/oversized-chunked"),
                    method: "GET".into(),
                    expected_status_min: 200,
                    expected_status_max: 299,
                    expected_body_contains: Some("OK".into()),
                },
            },
        ],
    };
    let (oversized_base_url, oversized_shutdown, oversized_runner, oversized_server) =
        spawn_agent_http(oversized_cfg).await;
    let res = client
        .get(format!("{oversized_base_url}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 503);
    let body: HealthResponse = serde_json::from_str(&res.text().await.unwrap()).unwrap();
    assert_eq!(body.status, "not_ready");
    assert!(body.checks.iter().all(|c| !c.ok));

    let _ = oversized_shutdown.send(true);
    let _ = oversized_runner.await;
    oversized_server.abort();
    upstream_handle.abort();
    chunked_handle.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn unix_probe_rejects_oversized_response_fail_closed() {
    use tokio::net::UnixListener;

    let dir = tempfile::tempdir().unwrap();
    let sock_path = dir.path().join("oversized.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();

    let ipc_handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (read_half, mut write_half) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                let mut line = String::new();
                if reader.read_line(&mut line).await.is_ok() {
                    let prefix = br#"{"ok":true,"pad":""#;
                    if write_half.write_all(prefix).await.is_err() {
                        return;
                    }
                    let payload = vec![b'A'; MAX_UNIX_PROBE_RESPONSE_BYTES + 1024];
                    let _ = write_half.write_all(&payload).await;
                    let _ = write_half.shutdown().await;
                }
            });
        }
    });

    let cfg = AgentConfig {
        service: "unix-oversized-check".into(),
        listen: "127.0.0.1:0".into(),
        probe_interval_ms: 150,
        shutdown_grace_ms: 0,
        probes: vec![ProbeSpec {
            name: "unix-oversized".into(),
            scope: ProbeScope::Readiness,
            timeout_ms: 1000,
            target: ProbeTarget::Unix {
                path: sock_path.display().to_string(),
                payload: Some(r#"{"command":"status"}"#.into()),
                expected_response_contains: Some(r#""ok":true"#.into()),
            },
        }],
    };

    let (base_url, shutdown_tx, runner_handle, server_handle) = spawn_agent_http(cfg).await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let res = client
        .get(format!("{base_url}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 503);
    let body: HealthResponse = serde_json::from_str(&res.text().await.unwrap()).unwrap();
    assert_eq!(body.status, "not_ready");
    assert!(!body.checks[0].ok);

    let _ = shutdown_tx.send(true);
    let _ = runner_handle.await;
    server_handle.abort();
    ipc_handle.abort();
}

struct PanickingProber;

#[async_trait]
impl Prober for PanickingProber {
    fn name(&self) -> &str {
        "panicking-probe"
    }

    fn kind(&self) -> &'static str {
        "custom"
    }

    fn scope(&self) -> ProbeScope {
        ProbeScope::Both
    }

    fn timeout(&self) -> Duration {
        Duration::from_secs(1)
    }

    async fn check(&self) -> ProbeOutcome {
        panic!("segredo-interno-panico-nao-deve-vazar");
    }
}

#[tokio::test]
async fn panicking_probe_transitions_readyz_and_healthz_to_503_fail_closed() {
    let calls = Arc::new(AtomicUsize::new(0));
    let probers: Vec<Arc<dyn Prober>> = vec![
        Arc::new(PanickingProber),
        Arc::new(CountingProber {
            calls: Arc::clone(&calls),
        }),
    ];
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (snapshot_rx, runner_handle) =
        spawn_probe_runner(probers, Duration::from_secs(10), shutdown_rx).await;

    let app = router(AppState {
        service: "panic-fail-closed-service".into(),
        snapshot_rx,
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // /readyz deve falhar fechado (HTTP 503) preservando a ordem deterministica dos slots e sem vazar o panico.
    let ready = client
        .get(format!("http://{addr}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(ready.status(), 503);
    let ready_text = ready.text().await.unwrap();
    assert!(!ready_text.contains("segredo-interno-panico-nao-deve-vazar"));
    let ready_body: HealthResponse = serde_json::from_str(&ready_text).unwrap();
    assert_eq!(ready_body.status, "not_ready");
    assert_eq!(ready_body.checks.len(), 2);
    assert_eq!(ready_body.checks[0].name, "panicking-probe");
    assert!(!ready_body.checks[0].ok);
    assert_eq!(ready_body.checks[0].detail, PROBE_ABORTED_DETAIL);
    assert_eq!(ready_body.checks[1].name, "counting-probe");
    assert!(ready_body.checks[1].ok);

    // /healthz tambem deve falhar fechado (HTTP 503) com a sonda abortada em checks[0] e sem vazar o panico.
    let live = client
        .get(format!("http://{addr}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(live.status(), 503);
    let live_text = live.text().await.unwrap();
    assert!(!live_text.contains("segredo-interno-panico-nao-deve-vazar"));
    let live_body: HealthResponse = serde_json::from_str(&live_text).unwrap();
    assert_eq!(live_body.status, "unhealthy");
    assert_eq!(live_body.checks.len(), 1);
    assert_eq!(live_body.checks[0].name, "panicking-probe");
    assert!(!live_body.checks[0].ok);
    assert_eq!(live_body.checks[0].detail, PROBE_ABORTED_DETAIL);

    let _ = shutdown_tx.send(true);
    let _ = runner_handle.await;
    server_handle.abort();
}

#[tokio::test]
async fn heartbeat_probe_rejects_oversized_corrupted_and_future_timestamps_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let now = unix_now_secs();

    // 1. Arquivo > MAX_HEARTBEAT_FILE_BYTES (mesmo com timestamp valido no inicio).
    let oversized_path = dir.path().join("oversized.heartbeat");
    let oversized_content = format!("{now}\n{}", " ".repeat(MAX_HEARTBEAT_FILE_BYTES));
    assert!(oversized_content.len() > MAX_HEARTBEAT_FILE_BYTES);
    std::fs::write(&oversized_path, oversized_content).unwrap();

    // 2. Conteudo nao-vazio corrompido (nao pode cair em fallback silencioso para mtime).
    let corrupted_text_path = dir.path().join("corrupted-text.heartbeat");
    std::fs::write(&corrupted_text_path, "nao-e-um-timestamp-valido\n").unwrap();

    // 3. Bytes UTF-8 invalidos.
    let corrupted_utf8_path = dir.path().join("corrupted-utf8.heartbeat");
    std::fs::write(&corrupted_utf8_path, [0xff_u8, 0xfe, 0xfd]).unwrap();

    // 4. Timestamp futuro acima de max_future_skew_secs (now + 30 com tolerancia 5s).
    let future_path = dir.path().join("future.heartbeat");
    std::fs::write(&future_path, format!("{}\n", now + 30)).unwrap();

    // 5. Caminho que nao e arquivo regular (diretorio).
    let dir_target = dir.path().join("not-a-regular-file");
    std::fs::create_dir(&dir_target).unwrap();

    let fail_cfg = AgentConfig {
        service: "heartbeat-fail-closed".into(),
        listen: "127.0.0.1:0".into(),
        probe_interval_ms: 150,
        shutdown_grace_ms: 0,
        probes: vec![
            ProbeSpec {
                name: "hb-oversized".into(),
                scope: ProbeScope::Readiness,
                timeout_ms: 1000,
                target: ProbeTarget::Heartbeat {
                    path: oversized_path.display().to_string(),
                    max_age_secs: 15,
                    max_future_skew_secs: 5,
                },
            },
            ProbeSpec {
                name: "hb-corrupted-text".into(),
                scope: ProbeScope::Readiness,
                timeout_ms: 1000,
                target: ProbeTarget::Heartbeat {
                    path: corrupted_text_path.display().to_string(),
                    max_age_secs: 15,
                    max_future_skew_secs: 5,
                },
            },
            ProbeSpec {
                name: "hb-corrupted-utf8".into(),
                scope: ProbeScope::Readiness,
                timeout_ms: 1000,
                target: ProbeTarget::Heartbeat {
                    path: corrupted_utf8_path.display().to_string(),
                    max_age_secs: 15,
                    max_future_skew_secs: 5,
                },
            },
            ProbeSpec {
                name: "hb-future".into(),
                scope: ProbeScope::Readiness,
                timeout_ms: 1000,
                target: ProbeTarget::Heartbeat {
                    path: future_path.display().to_string(),
                    max_age_secs: 15,
                    max_future_skew_secs: 5,
                },
            },
            ProbeSpec {
                name: "hb-directory".into(),
                scope: ProbeScope::Readiness,
                timeout_ms: 1000,
                target: ProbeTarget::Heartbeat {
                    path: dir_target.display().to_string(),
                    max_age_secs: 15,
                    max_future_skew_secs: 5,
                },
            },
        ],
    };
    fail_cfg.validate().unwrap();

    let (fail_base_url, fail_shutdown, fail_runner, fail_server) = spawn_agent_http(fail_cfg).await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let res = client
        .get(format!("{fail_base_url}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 503);
    let body: HealthResponse = serde_json::from_str(&res.text().await.unwrap()).unwrap();
    assert_eq!(body.status, "not_ready");
    assert_eq!(body.checks.len(), 5);
    for check in &body.checks {
        assert!(
            !check.ok,
            "sonda '{}' deveria falhar fechado, mas retornou ok ({})",
            check.name, check.detail
        );
    }

    let _ = fail_shutdown.send(true);
    let _ = fail_runner.await;
    fail_server.abort();

    // Controle positivo: timestamp futuro dentro da tolerancia configurada e arquivo vazio (mtime) passam.
    let tolerated_future_path = dir.path().join("tolerated-future.heartbeat");
    std::fs::write(&tolerated_future_path, format!("{}\n", now + 2)).unwrap();
    let empty_touch_path = dir.path().join("empty-touch.heartbeat");
    std::fs::write(&empty_touch_path, "").unwrap();

    let ok_cfg = AgentConfig {
        service: "heartbeat-valid-boundaries".into(),
        listen: "127.0.0.1:0".into(),
        probe_interval_ms: 150,
        shutdown_grace_ms: 0,
        probes: vec![
            ProbeSpec {
                name: "hb-tolerated-future".into(),
                scope: ProbeScope::Readiness,
                timeout_ms: 1000,
                target: ProbeTarget::Heartbeat {
                    path: tolerated_future_path.display().to_string(),
                    max_age_secs: 15,
                    max_future_skew_secs: 5,
                },
            },
            ProbeSpec {
                name: "hb-empty-touch".into(),
                scope: ProbeScope::Readiness,
                timeout_ms: 1000,
                target: ProbeTarget::Heartbeat {
                    path: empty_touch_path.display().to_string(),
                    max_age_secs: 15,
                    max_future_skew_secs: 5,
                },
            },
        ],
    };
    ok_cfg.validate().unwrap();

    let (ok_base_url, ok_shutdown, ok_runner, ok_server) = spawn_agent_http(ok_cfg).await;
    let ok_res = client
        .get(format!("{ok_base_url}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_res.status(), 200);
    let ok_body: HealthResponse = serde_json::from_str(&ok_res.text().await.unwrap()).unwrap();
    assert_eq!(ok_body.status, "ok");
    assert!(ok_body.checks.iter().all(|c| c.ok));

    let _ = ok_shutdown.send(true);
    let _ = ok_runner.await;
    ok_server.abort();
}
