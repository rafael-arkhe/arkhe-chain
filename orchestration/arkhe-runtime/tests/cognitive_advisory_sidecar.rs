use arkhe_runtime::cognitive_advisory::{
    AdvisorySource, CognitiveAdvisoryClient, CognitiveAdvisoryConfig, TelemetrySnapshot,
    ADVISORY_SCHEMA_VERSION,
};
use std::{
    net::TcpListener,
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use tokio::net::TcpListener as TokioTcpListener;

fn free_loopback_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback port");
    listener.local_addr().expect("local_addr").port()
}

struct SidecarGuard {
    child: Child,
}

impl Drop for SidecarGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_python_sidecar(port: u16) -> SidecarGuard {
    let python = std::env::var("ARKHE_PYTHON_BIN").unwrap_or_else(|_| "python3".to_string());
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf();
    let py_runtime = repo_root.join("cognition").join("arkhe-runtime");

    let child = Command::new(&python)
        .args([
            "-m",
            "arkhe_runtime.broker_service",
            "--port",
            &port.to_string(),
        ])
        .env("PYTHONPATH", &py_runtime)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap_or_else(|err| panic!("failed to spawn Python sidecar with {python}: {err}"));

    SidecarGuard { child }
}

async fn wait_for_health(port: u16, timeout: Duration) {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_millis(200))
        .no_proxy()
        .build()
        .expect("build health client");
    let url = format!("http://127.0.0.1:{port}/health");
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(resp) = client.get(&url).send().await {
            if resp.status().is_success() {
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    panic!("Python cognitive sidecar did not become healthy on port {port} within {timeout:?}");
}

#[tokio::test]
async fn queries_live_python_sidecar_over_loopback_http() {
    let port = free_loopback_port();
    let _sidecar = spawn_python_sidecar(port);
    wait_for_health(port, Duration::from_secs(5)).await;

    let client = CognitiveAdvisoryClient::new(CognitiveAdvisoryConfig {
        base_url: Some(format!("http://127.0.0.1:{port}")),
        timeout: Duration::from_secs(2),
    });

    let nominal = TelemetrySnapshot {
        cpu_usage: 35.0,
        network_latency: 25.0,
        active_connections: 150.0,
        memory_usage: 45.0,
    };
    let decision = client.advise(&nominal, None).await;
    assert_eq!(decision.source, AdvisorySource::Sidecar);
    assert_eq!(decision.schema_version, ADVISORY_SCHEMA_VERSION);
    assert_eq!(decision.mode, "read-only");
    assert_eq!(decision.anchor, "NOMINAL_ACTIVE");
    assert!(
        matches!(
            decision.action.as_str(),
            "OPTIMIZE_CONGESTION" | "MAINTAIN_STEADY_STATE" | "COLLECT_METRICS"
        ),
        "unexpected nominal action: {}",
        decision.action
    );
    assert!(decision.horizon >= 1);
    assert!(!decision.ranked_actions.is_empty());

    let critical = TelemetrySnapshot {
        cpu_usage: 95.0,
        network_latency: 440.0,
        active_connections: 900.0,
        memory_usage: 88.0,
    };
    let crit_decision = client.advise(&critical, Some("VIABILITY")).await;
    assert_eq!(crit_decision.source, AdvisorySource::Sidecar);
    assert_eq!(crit_decision.anchor, "CRITICAL_STRESS");
    assert_ne!(crit_decision.ethics.verdict, "VETO");
    assert!(
        matches!(
            crit_decision.action.as_str(),
            "SCALE_UP_RESOURCES" | "SHED_LIGHT_LOAD" | "TRIGGER_AGRESSIVE_PURGE"
        ),
        "unexpected critical action: {}",
        crit_decision.action
    );
}

#[tokio::test]
async fn fails_open_to_deterministic_fallback_when_sidecar_is_offline() {
    let offline_port = free_loopback_port();
    let client = CognitiveAdvisoryClient::new(CognitiveAdvisoryConfig {
        base_url: Some(format!("http://127.0.0.1:{offline_port}")),
        timeout: Duration::from_millis(200),
    });

    let critical = TelemetrySnapshot {
        cpu_usage: 96.0,
        network_latency: 450.0,
        active_connections: 920.0,
        memory_usage: 90.0,
    };
    let decision = client.advise(&critical, None).await;
    assert!(
        matches!(
            decision.source,
            AdvisorySource::DeterministicFallback { .. }
        ),
        "expected deterministic fallback, got {:?}",
        decision.source
    );
    assert_eq!(decision.anchor, "CRITICAL_STRESS");
    assert_eq!(decision.action, "SCALE_UP_RESOURCES");
    assert_eq!(decision.mode, "read-only");
}

#[tokio::test]
async fn fails_open_on_sidecar_timeout() {
    let listener = TokioTcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stalling listener");
    let port = listener.local_addr().expect("local_addr").port();
    let accept_task = tokio::spawn(async move {
        if let Ok((_socket, _)) = listener.accept().await {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    });

    let client = CognitiveAdvisoryClient::new(CognitiveAdvisoryConfig {
        base_url: Some(format!("http://127.0.0.1:{port}")),
        timeout: Duration::from_millis(120),
    });
    let nominal = TelemetrySnapshot {
        cpu_usage: 30.0,
        network_latency: 20.0,
        active_connections: 100.0,
        memory_usage: 40.0,
    };
    let decision = client.advise(&nominal, None).await;
    assert_eq!(
        decision.source,
        AdvisorySource::DeterministicFallback {
            reason: "sidecar_timeout".to_string()
        }
    );
    assert_eq!(decision.action, "MAINTAIN_STEADY_STATE");
    accept_task.abort();
}

async fn spawn_mock_json_sidecar(body: String) -> (u16, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TokioTcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock sidecar");
    let port = listener.local_addr().expect("local_addr").port();
    let handle = tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = [0u8; 2048];
            let _ = socket.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = socket.write_all(resp.as_bytes()).await;
        }
    });
    (port, handle)
}

#[tokio::test]
async fn rejects_unknown_action_from_mock_sidecar_with_deterministic_fallback() {
    let body = serde_json::json!({
        "schema_version": ADVISORY_SCHEMA_VERSION,
        "mode": "read-only",
        "anchor": "NOMINAL_ACTIVE",
        "goal": "VIABILITY",
        "action": "PURGE_NOW",
        "saturation": 0.1,
        "horizon": 1,
        "ethics": { "verdict": "ALLOW", "penalty": 0.0, "reasons": [] },
        "ranked_actions": []
    })
    .to_string();
    let (port, handle) = spawn_mock_json_sidecar(body).await;
    let client = CognitiveAdvisoryClient::new(CognitiveAdvisoryConfig {
        base_url: Some(format!("http://127.0.0.1:{port}")),
        timeout: Duration::from_secs(1),
    });
    let nominal = TelemetrySnapshot {
        cpu_usage: 30.0,
        network_latency: 20.0,
        active_connections: 100.0,
        memory_usage: 40.0,
    };
    let decision = client.advise(&nominal, None).await;
    assert_eq!(
        decision.source,
        AdvisorySource::DeterministicFallback {
            reason: "sidecar_disallowed_action".to_string()
        }
    );
    assert_eq!(decision.action, "MAINTAIN_STEADY_STATE");
    let _ = handle.await;
}

#[tokio::test]
async fn rejects_non_viability_goal_under_critical_stress_from_mock_sidecar() {
    let body = serde_json::json!({
        "schema_version": ADVISORY_SCHEMA_VERSION,
        "mode": "read-only",
        "anchor": "CRITICAL_STRESS",
        "goal": "COMPETENCE",
        "action": "SCALE_UP_RESOURCES",
        "saturation": 0.9,
        "horizon": 1,
        "ethics": { "verdict": "ALLOW", "penalty": 0.0, "reasons": [] },
        "ranked_actions": []
    })
    .to_string();
    let (port, handle) = spawn_mock_json_sidecar(body).await;
    let client = CognitiveAdvisoryClient::new(CognitiveAdvisoryConfig {
        base_url: Some(format!("http://127.0.0.1:{port}")),
        timeout: Duration::from_secs(1),
    });
    let critical = TelemetrySnapshot {
        cpu_usage: 95.0,
        network_latency: 450.0,
        active_connections: 900.0,
        memory_usage: 90.0,
    };
    let decision = client.advise(&critical, Some("COMPETENCE")).await;
    assert_eq!(
        decision.source,
        AdvisorySource::DeterministicFallback {
            reason: "sidecar_critical_goal_mismatch".to_string()
        }
    );
    assert_eq!(decision.goal, "VIABILITY");
    assert_eq!(decision.action, "SCALE_UP_RESOURCES");
    let _ = handle.await;
}
