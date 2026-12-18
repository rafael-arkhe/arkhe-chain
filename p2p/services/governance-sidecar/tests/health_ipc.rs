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
async fn health_probe_stays_o1_and_unblocked_under_large_ledger_and_active_lock() {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-gov-sidecar-o1-health-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let socket_path = dir.join("sidecar.sock");

    let engine = build_test_engine(None);

    let server = SidecarServer::bind(&socket_path, engine).unwrap();
    let engine_arc = server.engine();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let handle = tokio::spawn(async move {
        let _ = server.serve(shutdown_rx).await;
    });

    // Mantém o bloqueio de escrita exclusivo do GovernanceEngine ocupado durante as sondas de saúde.
    let engine_guard = engine_arc.write().await;
    let (expected_len, expected_head_hash) = {
        let mut ledger = engine_guard.ledger();
        for seq in 0..5_000u64 {
            ledger
                .append(
                    AuditEventType::GateDecision,
                    "o1-health-benchmark",
                    serde_json::json!({ "seq": seq, "allowed": true }),
                    1_770_000_000 + seq,
                )
                .unwrap();
        }
        (ledger.len(), ledger.head_hash().to_hex())
    };
    assert_eq!(expected_len, 5_000);

    let client = SidecarIpcClient::new(&socket_path);
    let ipc_start = Instant::now();
    let resp = tokio::time::timeout(Duration::from_millis(100), client.send(&IpcRequest::Health))
        .await
        .expect("IpcRequest::Health excedeu 100 ms com o bloqueio do motor ocupado")
        .unwrap();
    let ipc_elapsed = ipc_start.elapsed();
    assert!(
        ipc_elapsed < Duration::from_millis(100),
        "IpcRequest::Health levou {:?} (limite: 100 ms)",
        ipc_elapsed
    );
    match resp {
        IpcResponse::Health {
            ledger_len,
            ledger_head_hash,
            ready,
            ..
        } => {
            assert!(ready);
            assert_eq!(ledger_len, expected_len);
            assert_eq!(ledger_head_hash, expected_head_hash);
        }
        other => panic!("esperado IpcResponse::Health, obtido {other:?}"),
    }

    let bin = env!("CARGO_BIN_EXE_governance-sidecar");
    let cli_start = Instant::now();
    let cli_out = tokio::time::timeout(
        Duration::from_millis(100),
        tokio::process::Command::new(bin)
            .arg("--check-health")
            .arg("--socket")
            .arg(&socket_path)
            .output(),
    )
    .await
    .expect("--check-health excedeu 100 ms com o bloqueio do motor ocupado")
    .unwrap();
    let cli_elapsed = cli_start.elapsed();
    assert!(
        cli_out.status.success(),
        "esperado código de saída 0 em --check-health, stderr={}",
        String::from_utf8_lossy(&cli_out.stderr)
    );
    assert!(
        cli_elapsed < Duration::from_millis(100),
        "--check-health levou {:?} (limite: 100 ms)",
        cli_elapsed
    );
    let json: serde_json::Value = serde_json::from_slice(&cli_out.stdout).unwrap();
    assert_eq!(json["ready"], true);
    assert_eq!(json["ledger_len"], expected_len);

    drop(engine_guard);
    let _ = shutdown_tx.send(());
    let _ = handle.await;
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

    match client
        .send(&IpcRequest::GetAuditLedger { verify_full: false })
        .await
        .unwrap()
    {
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

#[tokio::test]
async fn audit_ledger_open_rejects_tampered_entry_and_opt_in_verify_full_succeeds() {
    use governance_sidecar::LedgerError;

    let dir = std::env::temp_dir().join(format!(
        "arkhe-gov-sidecar-tamper-verify-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let valid_ledger_path = dir.join("valid_ledger.ndjson");
    let tampered_ledger_path = dir.join("tampered_ledger.ndjson");
    let socket_path = dir.join("sidecar.sock");

    let expected_head_hash = {
        let mut ledger = AuditLedger::open(&valid_ledger_path).unwrap();
        ledger
            .append(
                AuditEventType::GateDecision,
                "runtime-alpha",
                serde_json::json!({ "allowed": true, "step": 1 }),
                1_770_100_001,
            )
            .unwrap();
        ledger
            .append(
                AuditEventType::Rollback,
                "runtime-alpha",
                serde_json::json!({ "checkpoint_id": "cp-1" }),
                1_770_100_002,
            )
            .unwrap();
        ledger.head_hash().to_hex()
    };

    // Adultera o payload da primeira entrada em disco e verifica rejeição fail-closed na abertura.
    let raw = std::fs::read_to_string(&valid_ledger_path).unwrap();
    let tampered_raw = raw.replacen("\"allowed\":true", "\"allowed\":false", 1);
    assert_ne!(raw, tampered_raw);
    std::fs::write(&tampered_ledger_path, tampered_raw).unwrap();

    let open_err = AuditLedger::open(&tampered_ledger_path)
        .err()
        .expect("AuditLedger::open deve rejeitar arquivo NDJSON adulterado");
    assert!(
        matches!(open_err, LedgerError::ChainIntegrityViolation { .. }),
        "esperado ChainIntegrityViolation, obtido {open_err:?}"
    );

    let mut rng = OsRng;
    let sidecar_signing_key = SigningKey::generate(&mut rng);
    let validator_key = SigningKey::generate(&mut rng);
    let operator_key = SigningKey::generate(&mut rng);

    let mut validators = HashMap::new();
    validators.insert("validator_0".to_string(), validator_key.verifying_key());
    let mut human_operators = HashMap::new();
    human_operators.insert("operator_0".to_string(), operator_key.verifying_key());

    let tampered_engine = GovernanceEngine::new(GovernanceConfig {
        sidecar_signing_key: sidecar_signing_key.clone(),
        validators: validators.clone(),
        byzantine_nodes: 0,
        human_operators: human_operators.clone(),
        human_quorum_threshold: 1,
        lease_ttl_secs: 60,
        ledger_path: Some(tampered_ledger_path.clone()),
        replay_journal_path: None,
        trusted_telemetry_pubkeys: vec![validator_key.verifying_key().to_bytes()],
        policy_manifest: None,
        gateway_policy: GatewayTrustPolicy::default(),
    });
    assert!(
        tampered_engine.is_err(),
        "GovernanceEngine::new deve falhar fechado quando o ledger em disco está adulterado"
    );

    // Verifica desserialização retrocompatível de GetAuditLedger sem verify_full explícito.
    let legacy_req: IpcRequest = serde_json::from_str(r#"{"type":"get_audit_ledger"}"#).unwrap();
    assert!(matches!(
        legacy_req,
        IpcRequest::GetAuditLedger { verify_full: false }
    ));

    let engine = GovernanceEngine::new(GovernanceConfig {
        sidecar_signing_key,
        validators,
        byzantine_nodes: 0,
        human_operators,
        human_quorum_threshold: 1,
        lease_ttl_secs: 60,
        ledger_path: Some(valid_ledger_path.clone()),
        replay_journal_path: None,
        trusted_telemetry_pubkeys: vec![validator_key.verifying_key().to_bytes()],
        policy_manifest: None,
        gateway_policy: GatewayTrustPolicy::default(),
    })
    .unwrap();

    let server = SidecarServer::bind(&socket_path, engine).unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let handle = tokio::spawn(async move {
        let _ = server.serve(shutdown_rx).await;
    });

    let client = SidecarIpcClient::new(&socket_path);

    let default_resp = client
        .send(&IpcRequest::GetAuditLedger { verify_full: false })
        .await
        .unwrap();
    match default_resp {
        IpcResponse::AuditLedger {
            chain_valid,
            head_hash,
            entries,
        } => {
            assert!(chain_valid);
            assert_eq!(head_hash, expected_head_hash);
            assert_eq!(entries.len(), 2);
        }
        other => panic!("esperado IpcResponse::AuditLedger, obtido {other:?}"),
    }

    let full_resp = client
        .send(&IpcRequest::GetAuditLedger { verify_full: true })
        .await
        .unwrap();
    match full_resp {
        IpcResponse::AuditLedger {
            chain_valid,
            head_hash,
            entries,
        } => {
            assert!(chain_valid);
            assert_eq!(head_hash, expected_head_hash);
            assert_eq!(entries.len(), 2);
        }
        other => panic!("esperado IpcResponse::AuditLedger com verify_full=true, obtido {other:?}"),
    }

    let _ = shutdown_tx.send(());
    let _ = handle.await;
    let _ = std::fs::remove_dir_all(&dir);
}
