use arkhe_openclaw::GatewayTrustPolicy;
use ed25519_dalek::SigningKey;
use governance_sidecar::{
    AuditEventType, AuditLedger, GovernanceConfig, GovernanceEngine, IpcRequest, IpcResponse,
    SidecarIpcClient, SidecarServer,
};
use rand::rngs::OsRng;
use std::collections::HashMap;
use std::time::{Duration, Instant};

fn build_test_engine(ledger_path: Option<std::path::PathBuf>) -> GovernanceEngine {
    let mut rng = OsRng;
    let sidecar_signing_key = SigningKey::generate(&mut rng);
    let validator_key = SigningKey::generate(&mut rng);
    let operator_key = SigningKey::generate(&mut rng);

    let mut validators = HashMap::new();
    validators.insert("validator_0".to_string(), validator_key.verifying_key());
    let mut human_operators = HashMap::new();
    human_operators.insert("operator_0".to_string(), operator_key.verifying_key());

    GovernanceEngine::new(GovernanceConfig {
        sidecar_signing_key,
        validators,
        byzantine_nodes: 0,
        human_operators,
        human_quorum_threshold: 1,
        lease_ttl_secs: 60,
        ledger_path,
        replay_journal_path: None,
        trusted_telemetry_pubkeys: vec![validator_key.verifying_key().to_bytes()],
        policy_manifest: None,
        gateway_policy: GatewayTrustPolicy::default(),
    })
    .unwrap()
}

#[tokio::test]
async fn governance_sidecar_ipc_health_and_check_health_cli() {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-gov-sidecar-health-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let socket_path = dir.join("sidecar.sock");

    let engine = build_test_engine(None);

    let server = SidecarServer::bind(&socket_path, engine).unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let handle = tokio::spawn(async move {
        let _ = server.serve(shutdown_rx).await;
    });

    let client = SidecarIpcClient::new(&socket_path);
    let resp = client.send(&IpcRequest::Health).await.unwrap();
    assert!(matches!(resp, IpcResponse::Health { ready: true, .. }));

    let bin = env!("CARGO_BIN_EXE_governance-sidecar");
    let ok_out = tokio::process::Command::new(bin)
        .arg("--check-health")
        .arg("--socket")
        .arg(&socket_path)
        .output()
        .await
        .unwrap();
    assert!(
        ok_out.status.success(),
        "expected exit 0 for healthy governance-sidecar, stderr={}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(json["ready"], true);

    let _ = shutdown_tx.send(());
    let _ = handle.await;

    let missing = dir.join("missing.sock");
    let fail_out = tokio::process::Command::new(bin)
        .arg("--check-health")
        .arg("--socket")
        .arg(&missing)
        .output()
        .await
        .unwrap();
    assert!(!fail_out.status.success());

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_health_and_policy_reads_do_not_stall_during_ledger_verify() {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-gov-sidecar-concurrent-reads-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let socket_path = dir.join("sidecar.sock");

    let engine = build_test_engine(None);
    {
        let mut ledger = engine.ledger();
        for seq in 0..5_000u64 {
            ledger
                .append(
                    AuditEventType::GateDecision,
                    "quadratic-agi",
                    serde_json::json!({
                        "seq": seq,
                        "allowed": true,
                        "action": "continue",
                    }),
                    1_770_000_000 + seq,
                )
                .unwrap();
        }
        assert_eq!(ledger.len(), 5_000);
    }

    let server = SidecarServer::bind(&socket_path, engine)
        .unwrap()
        .with_verify_interval(Duration::from_millis(25));
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let handle = tokio::spawn(async move {
        let _ = server.serve(shutdown_rx).await;
    });

    // Yield briefly so the background verification task starts its first 5,000-entry scan.
    tokio::time::sleep(Duration::from_millis(5)).await;

    let client = SidecarIpcClient::new(&socket_path);
    let started = Instant::now();
    let mut join_set = tokio::task::JoinSet::new();
    for i in 0..16 {
        let client = client.clone();
        join_set.spawn(async move {
            if i % 2 == 0 {
                client.send(&IpcRequest::Health).await
            } else {
                client.send(&IpcRequest::GetPolicyManifest).await
            }
        });
    }

    let mut health_count = 0usize;
    let mut policy_count = 0usize;
    while let Some(res) = join_set.join_next().await {
        match res.unwrap().unwrap() {
            IpcResponse::Health {
                ready,
                ledger_len,
                components,
                ..
            } => {
                assert!(ready);
                assert_eq!(ledger_len, 5_000);
                assert_eq!(
                    components.get("audit_ledger"),
                    Some(&arkhe_health::ComponentStatus::Ready)
                );
                health_count += 1;
            }
            IpcResponse::PolicyManifest { .. } => {
                policy_count += 1;
            }
            other => panic!("resposta IPC inesperada durante leituras concorrentes: {other:?}"),
        }
    }
    let elapsed = started.elapsed();
    assert_eq!(health_count, 8);
    assert_eq!(policy_count, 8);
    assert!(
        elapsed < Duration::from_millis(200),
        "leituras concorrentes Health + GetPolicyManifest excederam 200ms durante verificação de 5.000 entradas: {elapsed:?}"
    );

    let _ = shutdown_tx.send(());
    tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("serve_with_shutdown deve encerrar tarefa de verificação em segundo plano sem vazamentos")
        .unwrap();

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn background_verifier_detects_tampering_and_open_rejects_tampered_file() {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-gov-sidecar-tamper-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let socket_path = dir.join("sidecar.sock");
    let ledger_path = dir.join("audit_ledger.ndjson");

    let engine = build_test_engine(Some(ledger_path.clone()));
    {
        let mut ledger = engine.ledger();
        ledger
            .append(
                AuditEventType::GateDecision,
                "quadratic-agi",
                serde_json::json!({"allowed": true}),
                1_770_000_001,
            )
            .unwrap();
    }

    let server = SidecarServer::bind(&socket_path, engine)
        .unwrap()
        .with_verify_interval(Duration::from_millis(20));
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let handle = tokio::spawn(async move {
        let _ = server.serve(shutdown_rx).await;
    });

    let client = SidecarIpcClient::new(&socket_path);
    let initial = client.send(&IpcRequest::Health).await.unwrap();
    assert!(matches!(initial, IpcResponse::Health { ready: true, .. }));

    // Tamper with the persisted ledger file on disk.
    let contents = std::fs::read_to_string(&ledger_path).unwrap();
    let tampered = contents.replacen("\"allowed\":true", "\"allowed\":false", 1);
    assert_ne!(contents, tampered);
    std::fs::write(&ledger_path, tampered).unwrap();

    // Background verifier must mark audit_ledger Unavailable and ready=false.
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut degraded_observed = false;
    while Instant::now() < deadline {
        if let IpcResponse::Health {
            ready, components, ..
        } = client.send(&IpcRequest::Health).await.unwrap()
        {
            if !ready
                && components.get("audit_ledger")
                    == Some(&arkhe_health::ComponentStatus::Unavailable)
            {
                degraded_observed = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        degraded_observed,
        "verificador em segundo plano deveria marcar audit_ledger como Unavailable após adulteração"
    );

    match client.send(&IpcRequest::GetAuditLedger).await.unwrap() {
        IpcResponse::AuditLedger { chain_valid, .. } => assert!(!chain_valid),
        other => panic!("esperado AuditLedger, obtido {other:?}"),
    }

    let _ = shutdown_tx.send(());
    tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("encerramento limpo após adulteração")
        .unwrap();

    // Startup must still fail closed on the tampered ledger file.
    assert!(
        AuditLedger::open(&ledger_path).is_err(),
        "AuditLedger::open deve falhar fechado ao abrir arquivo adulterado"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
