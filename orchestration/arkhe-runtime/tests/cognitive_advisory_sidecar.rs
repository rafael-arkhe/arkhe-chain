use arkhe_runtime::cognitive_advisory::{
    AdvisoryAction, AdvisorySource, CognitiveAdvisoryClient, CognitiveAdvisoryConfig,
    CognitiveAnchor, CognitiveGoal, EthicsVerdict, TelemetrySnapshot, ADVISORY_SCHEMA_VERSION,
};
use std::{
    net::TcpListener,
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener as TokioTcpListener;

const TEST_HMAC_SECRET: &str = "arkhe-test-advisory-hmac-secret-v2";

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

fn spawn_python_sidecar(port: u16, hmac_secret: Option<&str>) -> SidecarGuard {
    let python = std::env::var("ARKHE_PYTHON_BIN").unwrap_or_else(|_| "python3".to_string());
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf();
    let py_runtime = repo_root.join("cognition").join("arkhe-runtime");

    let mut cmd = Command::new(&python);
    cmd.args([
        "-m",
        "arkhe_runtime.broker_service",
        "--port",
        &port.to_string(),
    ])
    .env("PYTHONPATH", &py_runtime)
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    if let Some(secret) = hmac_secret {
        cmd.env("ARKHE_ADVISORY_HMAC_SECRET", secret);
    } else {
        cmd.env_remove("ARKHE_ADVISORY_HMAC_SECRET");
    }

    let child = cmd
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

async fn spawn_mock_json_server(body: String) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TokioTcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock listener");
    let port = listener.local_addr().expect("local_addr").port();
    let handle = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });
    (port, handle)
}

#[tokio::test]
async fn queries_live_python_sidecar_over_loopback_http() {
    let port = free_loopback_port();
    let _sidecar = spawn_python_sidecar(port, Some(TEST_HMAC_SECRET));
    wait_for_health(port, Duration::from_secs(5)).await;

    let client = CognitiveAdvisoryClient::new(CognitiveAdvisoryConfig {
        base_url: Some(format!("http://127.0.0.1:{port}")),
        timeout: Duration::from_secs(2),
        hmac_secret: Some(TEST_HMAC_SECRET.to_string()),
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
    assert_eq!(decision.anchor, CognitiveAnchor::NominalActive);
    assert!(
        matches!(
            decision.action,
            AdvisoryAction::OptimizeCongestion
                | AdvisoryAction::MaintainSteadyState
                | AdvisoryAction::CollectMetrics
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
    // Even if COMPETENCE is requested under CRITICAL_STRESS with valid HMAC,
    // both Python driver and Rust policy enforce VIABILITY.
    let crit_decision = client.advise(&critical, Some("COMPETENCE")).await;
    assert_eq!(crit_decision.source, AdvisorySource::Sidecar);
    assert_eq!(crit_decision.anchor, CognitiveAnchor::CriticalStress);
    assert_eq!(crit_decision.goal, CognitiveGoal::Viability);
    assert_ne!(crit_decision.ethics.verdict, EthicsVerdict::Veto);
    assert!(
        matches!(
            crit_decision.action,
            AdvisoryAction::ScaleUpResources
                | AdvisoryAction::ShedLightLoad
                | AdvisoryAction::TriggerAggressivePurge
        ),
        "unexpected critical action: {}",
        crit_decision.action
    );

    // Wrong HMAC secret fails closed when goal override is present.
    let bad_hmac_client = CognitiveAdvisoryClient::new(CognitiveAdvisoryConfig {
        base_url: Some(format!("http://127.0.0.1:{port}")),
        timeout: Duration::from_secs(2),
        hmac_secret: Some("wrong-secret".to_string()),
    });
    let rejected = bad_hmac_client.advise(&nominal, Some("COMPETENCE")).await;
    assert_eq!(
        rejected.source,
        AdvisorySource::DeterministicFallback {
            reason: "sidecar_http_401".to_string()
        }
    );
}

#[tokio::test]
async fn rejects_unknown_action_and_misspelled_purge_fail_closed() {
    let critical = TelemetrySnapshot {
        cpu_usage: 96.0,
        network_latency: 450.0,
        active_connections: 900.0,
        memory_usage: 90.0,
    };

    for bad_action in ["TRIGGER_AGRESSIVE_PURGE", "UNLISTED_EXFIL_ACTION"] {
        let payload = serde_json::json!({
            "schema_version": "v2",
            "mode": "read-only",
            "anchor": "CRITICAL_STRESS",
            "goal": "VIABILITY",
            "action": bad_action,
            "saturation": 0.9,
            "horizon": 1,
            "ethics": {"verdict": "ALLOW", "penalty": 0.0, "reasons": []},
            "ranked_actions": []
        })
        .to_string();
        let (port, handle) = spawn_mock_json_server(payload).await;
        let client = CognitiveAdvisoryClient::new(CognitiveAdvisoryConfig {
            base_url: Some(format!("http://127.0.0.1:{port}")),
            timeout: Duration::from_secs(1),
            hmac_secret: None,
        });
        let decision = client.advise(&critical, None).await;
        assert_eq!(
            decision.source,
            AdvisorySource::DeterministicFallback {
                reason: "sidecar_schema_rejected".to_string()
            },
            "expected fail-closed fallback for action {bad_action}"
        );
        handle.abort();
    }
}

#[tokio::test]
async fn rust_policy_evaluator_rejects_critical_goal_override_and_unsafe_purge() {
    let critical = TelemetrySnapshot {
        cpu_usage: 96.0,
        network_latency: 450.0,
        active_connections: 900.0,
        memory_usage: 90.0,
    };

    // Case 1: Sidecar tries to return COMPETENCE under CRITICAL_STRESS.
    let bad_goal_payload = serde_json::json!({
        "schema_version": "v2",
        "mode": "read-only",
        "anchor": "CRITICAL_STRESS",
        "goal": "COMPETENCE",
        "action": "SCALE_UP_RESOURCES",
        "saturation": 0.9,
        "horizon": 1,
        "ethics": {"verdict": "ALLOW", "penalty": 0.0, "reasons": []},
        "ranked_actions": []
    })
    .to_string();
    let (port1, h1) = spawn_mock_json_server(bad_goal_payload).await;
    let client1 = CognitiveAdvisoryClient::new(CognitiveAdvisoryConfig {
        base_url: Some(format!("http://127.0.0.1:{port1}")),
        timeout: Duration::from_secs(1),
        hmac_secret: None,
    });
    let d1 = client1.advise(&critical, None).await;
    assert_eq!(
        d1.source,
        AdvisorySource::DeterministicFallback {
            reason: "policy_critical_stress_requires_viability".to_string()
        }
    );
    h1.abort();

    // Case 2: Sidecar tries to return TRIGGER_AGGRESSIVE_PURGE with saturation < 0.5.
    let low_sat_purge = serde_json::json!({
        "schema_version": "v2",
        "mode": "read-only",
        "anchor": "CRITICAL_STRESS",
        "goal": "VIABILITY",
        "action": "TRIGGER_AGGRESSIVE_PURGE",
        "saturation": 0.2,
        "horizon": 1,
        "ethics": {"verdict": "ALLOW", "penalty": 0.0, "reasons": []},
        "ranked_actions": []
    })
    .to_string();
    let (port2, h2) = spawn_mock_json_server(low_sat_purge).await;
    let client2 = CognitiveAdvisoryClient::new(CognitiveAdvisoryConfig {
        base_url: Some(format!("http://127.0.0.1:{port2}")),
        timeout: Duration::from_secs(1),
        hmac_secret: None,
    });
    let d2 = client2.advise(&critical, None).await;
    assert_eq!(
        d2.source,
        AdvisorySource::DeterministicFallback {
            reason: "policy_ethics_veto".to_string()
        }
    );
    h2.abort();
}

#[tokio::test]
async fn fails_open_to_deterministic_fallback_when_sidecar_is_offline() {
    let offline_port = free_loopback_port();
    let client = CognitiveAdvisoryClient::new(CognitiveAdvisoryConfig {
        base_url: Some(format!("http://127.0.0.1:{offline_port}")),
        timeout: Duration::from_millis(200),
        hmac_secret: None,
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
    assert_eq!(decision.anchor, CognitiveAnchor::CriticalStress);
    assert_eq!(decision.action, AdvisoryAction::ScaleUpResources);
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
        hmac_secret: None,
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
    assert_eq!(decision.action, AdvisoryAction::MaintainSteadyState);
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
        hmac_secret: None,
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
            reason: "sidecar_schema_rejected".to_string()
        }
    );
    assert_eq!(decision.action, AdvisoryAction::MaintainSteadyState);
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
        hmac_secret: Some(TEST_HMAC_SECRET.to_string()),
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
            reason: "policy_critical_stress_requires_viability".to_string()
        }
    );
    assert_eq!(decision.goal, CognitiveGoal::Viability);
    assert_eq!(decision.action, AdvisoryAction::ScaleUpResources);
    let _ = handle.await;
}
