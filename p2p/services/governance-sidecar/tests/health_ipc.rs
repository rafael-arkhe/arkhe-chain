use arkhe_core::Digest32;
use arkhe_openclaw::GatewayTrustPolicy;
use ed25519_dalek::SigningKey;
use governance_sidecar::{
    AuditEventType, AuditLedger, GovernanceConfig, GovernanceEngine, IpcRequest, IpcResponse,
    LedgerError, SidecarIpcClient, SidecarServer, DEFAULT_CHECKPOINT_INTERVAL,
};
use rand::rngs::OsRng;
use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, Instant};

fn build_test_engine(ledger_path: Option<PathBuf>) -> GovernanceEngine {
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
        allowed_weights_dir: None,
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
async fn ledger_checkpoint_health_and_paginated_query_after_restart() {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-gov-sidecar-checkpoint-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let socket_path = dir.join("sidecar.sock");
    let ledger_path = dir.join("audit_ledger.sqlite");

    // Escreve entradas abrangendo múltiplos checkpoints (2 * DEFAULT_CHECKPOINT_INTERVAL + 22).
    let total_entries = (DEFAULT_CHECKPOINT_INTERVAL * 2 + 22) as usize;
    let expected_checkpoint_seq = DEFAULT_CHECKPOINT_INTERVAL * 2;

    let head_hash_before_restart = {
        let engine = build_test_engine(Some(ledger_path.clone()));
        let server = SidecarServer::bind(&socket_path, engine).unwrap();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let handle = tokio::spawn(async move {
            let _ = server.serve(shutdown_rx).await;
        });

        let client = SidecarIpcClient::new(&socket_path);
        for idx in 1..=total_entries {
            let resp = client
                .send(&IpcRequest::RecordRollback {
                    runtime_id: "quadratic-agi".to_string(),
                    checkpoint_id: format!("cp-{idx:04}"),
                    checkpoint_digest: format!("{idx:064x}"),
                    reason: "teste_checkpoint_wal".to_string(),
                })
                .await
                .unwrap();
            assert!(
                matches!(resp, IpcResponse::RollbackRecorded { .. }),
                "esperado RollbackRecorded na entrada {idx}, obtido: {resp:?}"
            );
        }

        let health_resp = client.send(&IpcRequest::Health).await.unwrap();
        let head_hash = match health_resp {
            IpcResponse::Health {
                ledger_len,
                ledger_head_hash,
                ledger_checkpoint_sequence,
                ledger_checkpoint_digest,
                ready,
                ..
            } => {
                assert!(ready);
                assert_eq!(ledger_len, total_entries);
                assert_eq!(ledger_checkpoint_sequence, Some(expected_checkpoint_seq));
                assert!(
                    ledger_checkpoint_digest
                        .as_deref()
                        .is_some_and(|d| d.len() == 64),
                    "checkpoint_digest esperado no Health"
                );
                ledger_head_hash
            }
            other => panic!("esperado IpcResponse::Health, obtido {other:?}"),
        };

        let _ = shutdown_tx.send(());
        let _ = handle.await;
        head_hash
    };

    // Reinicia o sidecar a partir do mesmo arquivo SQLite WAL.
    let restarted_engine = build_test_engine(Some(ledger_path.clone()));
    let restarted_server = SidecarServer::bind(&socket_path, restarted_engine).unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let restarted_handle = tokio::spawn(async move {
        let _ = restarted_server.serve(shutdown_rx).await;
    });

    let client = SidecarIpcClient::new(&socket_path);

    // 1. IpcRequest::Health após reinício deve completar em < 100 ms usando verificação por checkpoint.
    let probe_start = Instant::now();
    let health_after_restart = client.send(&IpcRequest::Health).await.unwrap();
    let probe_elapsed = probe_start.elapsed();
    assert!(
        probe_elapsed < Duration::from_millis(100),
        "IpcRequest::Health excedeu 100 ms após reinício: {probe_elapsed:?}"
    );
    match health_after_restart {
        IpcResponse::Health {
            ledger_len,
            ledger_head_hash,
            ledger_checkpoint_sequence,
            ledger_checkpoint_digest,
            ready,
            ..
        } => {
            assert!(ready);
            assert_eq!(ledger_len, total_entries);
            assert_eq!(ledger_head_hash, head_hash_before_restart);
            assert_eq!(ledger_checkpoint_sequence, Some(expected_checkpoint_seq));
            assert!(
                ledger_checkpoint_digest
                    .as_deref()
                    .is_some_and(|d| d.len() == 64),
                "esperado digest de checkpoint verificado após reinício"
            );
        }
        other => panic!("esperado IpcResponse::Health após reinício, obtido {other:?}"),
    }

    // 2. Paginação por cursor em GetAuditLedger retorna exatamente todas as entradas encadeadas por hash.
    let mut collected = Vec::with_capacity(total_entries);
    let mut cursor: Option<u64> = None;
    let page_size = 25usize;
    loop {
        let resp = client
            .send(&IpcRequest::GetAuditLedger {
                after_sequence: cursor,
                limit: Some(page_size),
                verify_full: false,
            })
            .await
            .unwrap();
        match resp {
            IpcResponse::AuditLedger {
                chain_valid,
                head_hash,
                entries,
            } => {
                assert!(chain_valid);
                assert_eq!(head_hash, head_hash_before_restart);
                if entries.is_empty() {
                    break;
                }
                assert!(entries.len() <= page_size);
                cursor = entries.last().map(|e| e.sequence);
                collected.extend(entries);
            }
            other => panic!("esperado IpcResponse::AuditLedger, obtido {other:?}"),
        }
    }

    assert_eq!(collected.len(), total_entries);
    let mut expected_prev = Digest32::ZERO.to_hex();
    for (idx, entry) in collected.iter().enumerate() {
        let expected_seq = (idx as u64) + 1;
        assert_eq!(entry.sequence, expected_seq);
        assert_eq!(entry.previous_hash, expected_prev);
        assert_eq!(
            entry.entry_hash,
            entry.compute_entry_hash().unwrap().to_hex()
        );
        expected_prev = entry.entry_hash.clone();
    }
    assert_eq!(expected_prev, head_hash_before_restart);

    // 3. Remover/adulterar o checkpoint persistido deve fazer IpcRequest::Health falhar (fail-closed).
    {
        let conn = rusqlite::Connection::open(&ledger_path).unwrap();
        conn.execute(
            "UPDATE audit_checkpoints SET checkpoint_digest = ?1 WHERE checkpoint_sequence = ?2",
            rusqlite::params!["00".repeat(32), expected_checkpoint_seq as i64],
        )
        .unwrap();
    }
    let tampered_health = client.send(&IpcRequest::Health).await.unwrap();
    assert!(
        matches!(
            tampered_health,
            IpcResponse::Health {
                ready: false,
                ref components,
                ..
            } if components.get("audit_ledger") == Some(&arkhe_health::ComponentStatus::Unavailable)
        ),
        "IpcRequest::Health deveria sinalizar audit_ledger indisponível após checkpoint adulterado, obtido: {tampered_health:?}"
    );

    let _ = shutdown_tx.send(());
    let _ = restarted_handle.await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn legacy_ndjson_migration_preserves_head_hash_and_rejects_tampering() {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-gov-sidecar-ndjson-migration-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    // Gera um conjunto de entradas legadas válidas no formato NDJSON.
    let mut reference = AuditLedger::in_memory();
    let mut legacy_entries = Vec::new();
    for i in 1..=5u64 {
        let entry = reference
            .append(
                AuditEventType::Rollback,
                "legacy-runtime",
                serde_json::json!({"checkpoint_id": format!("legacy-cp-{i}"), "step": i}),
                1_770_100_000 + i,
            )
            .unwrap();
        legacy_entries.push(entry);
    }
    let expected_head_hash = reference.head_hash();

    let valid_ndjson = dir.join("valid_legacy.ndjson");
    {
        let mut f = std::fs::File::create(&valid_ndjson).unwrap();
        for entry in &legacy_entries {
            writeln!(f, "{}", serde_json::to_string(entry).unwrap()).unwrap();
        }
    }

    let opened = AuditLedger::open(&valid_ndjson).unwrap();
    assert_eq!(opened.len(), legacy_entries.len());
    assert_eq!(opened.head_hash(), expected_head_hash);
    assert!(opened.verify_tail_since_checkpoint().is_ok());
    assert!(opened.verify_chain().is_ok());
    drop(opened);

    // Linha adulterada no NDJSON legado deve falhar fechado.
    let tampered_ndjson = dir.join("tampered_legacy.ndjson");
    {
        let mut f = std::fs::File::create(&tampered_ndjson).unwrap();
        for (idx, entry) in legacy_entries.iter().enumerate() {
            let mut item = entry.clone();
            if idx == 3 {
                item.payload = serde_json::json!({"checkpoint_id": "forged", "step": 999});
            }
            writeln!(f, "{}", serde_json::to_string(&item).unwrap()).unwrap();
        }
    }
    let err = AuditLedger::open(&tampered_ndjson)
        .err()
        .expect("NDJSON com linha adulterada deve ser rejeitado");
    assert!(matches!(
        err,
        LedgerError::ChainIntegrityViolation { sequence: 4, .. }
    ));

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

    // Adultera a entrada persistida no banco SQLite WAL em disco.
    {
        let conn = rusqlite::Connection::open(&ledger_path).unwrap();
        conn.execute(
            "UPDATE audit_entries SET payload_json = ?1 WHERE sequence = 1",
            [r#"{"allowed":false}"#],
        )
        .unwrap();
    }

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
        .send(&IpcRequest::GetAuditLedger {
            after_sequence: None,
            limit: None,
            verify_full: false,
        })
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
    let dir = std::env::temp_dir().join(format!(
        "arkhe-gov-sidecar-tamper-verify-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let valid_ledger_path = dir.join("valid_ledger.sqlite");
    let tampered_ledger_path = dir.join("tampered_ledger.sqlite");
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

    // Cria uma cópia em SQLite WAL e adultera o payload da primeira entrada em disco
    // para verificar rejeição fail-closed na abertura.
    {
        let mut tampered_ledger = AuditLedger::open(&tampered_ledger_path).unwrap();
        tampered_ledger
            .append(
                AuditEventType::GateDecision,
                "runtime-alpha",
                serde_json::json!({ "allowed": true, "step": 1 }),
                1_770_100_001,
            )
            .unwrap();
        tampered_ledger
            .append(
                AuditEventType::Rollback,
                "runtime-alpha",
                serde_json::json!({ "checkpoint_id": "cp-1" }),
                1_770_100_002,
            )
            .unwrap();
    }
    {
        let conn = rusqlite::Connection::open(&tampered_ledger_path).unwrap();
        conn.execute(
            "UPDATE audit_entries SET payload_json = ?1 WHERE sequence = 1",
            [r#"{"allowed":false,"step":1}"#],
        )
        .unwrap();
    }

    let open_err = AuditLedger::open(&tampered_ledger_path)
        .err()
        .expect("AuditLedger::open deve rejeitar banco SQLite adulterado");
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
        allowed_weights_dir: None,
    });
    assert!(
        tampered_engine.is_err(),
        "GovernanceEngine::new deve falhar fechado quando o ledger em disco está adulterado"
    );

    // Verifica desserialização retrocompatível de GetAuditLedger sem campos opcionais explícitos.
    let legacy_req: IpcRequest = serde_json::from_str(r#"{"type":"get_audit_ledger"}"#).unwrap();
    assert!(matches!(
        legacy_req,
        IpcRequest::GetAuditLedger {
            after_sequence: None,
            limit: None,
            verify_full: false,
        }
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
        allowed_weights_dir: None,
    })
    .unwrap();

    let server = SidecarServer::bind(&socket_path, engine).unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let handle = tokio::spawn(async move {
        let _ = server.serve(shutdown_rx).await;
    });

    let client = SidecarIpcClient::new(&socket_path);

    let default_resp = client
        .send(&IpcRequest::GetAuditLedger {
            after_sequence: None,
            limit: None,
            verify_full: false,
        })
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
        .send(&IpcRequest::GetAuditLedger {
            after_sequence: None,
            limit: None,
            verify_full: true,
        })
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

#[tokio::test]
async fn policy_manifest_digest_fails_closed_on_non_finite_and_rejects_unknown_fields() {
    use arkhe_core::hash_blake3;
    use governance_sidecar::{
        AuthorityPolicyManifest, ConstitutionalEnvelopeSummary, EvaluationReceipt,
        EvaluatorKeyRegistry, GuardrailPolicyDeltaSummary, MetacognitiveProfile,
        StepMetricsSummary, VerificationOutcome, RECEIPT_SCHEMA_VERSION,
    };
    use std::collections::BTreeMap;

    let empty_digest = hash_blake3(b"").to_hex();

    // 1. Verifica consumidor IPC GetPolicyManifest: o digest retornado coincide com try_digest_hex().
    let dir = std::env::temp_dir().join(format!(
        "arkhe-gov-sidecar-policy-digest-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let socket_path = dir.join("sidecar.sock");

    let engine = build_test_engine(None);
    let expected_digest = engine
        .policy_manifest()
        .try_digest_hex()
        .expect("manifesto válido deve produzir digest canônico");
    assert_eq!(expected_digest.len(), 64);
    assert_ne!(expected_digest, empty_digest);

    let server = SidecarServer::bind(&socket_path, engine).unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let handle = tokio::spawn(async move {
        let _ = server.serve(shutdown_rx).await;
    });

    let client = SidecarIpcClient::new(&socket_path);
    match client.send(&IpcRequest::GetPolicyManifest).await.unwrap() {
        IpcResponse::PolicyManifest {
            policy_digest,
            manifest,
            ..
        } => {
            assert_eq!(policy_digest, expected_digest);
            assert_eq!(manifest.try_digest_hex().unwrap(), expected_digest);
        }
        other => panic!("esperado IpcResponse::PolicyManifest, obtido {other:?}"),
    }

    let _ = shutdown_tx.send(());
    let _ = handle.await;

    // 2. f64 não-finito (NaN / +Inf / -Inf) deve falhar fechado e nunca retornar hash_blake3(b"").
    let base_manifest = AuthorityPolicyManifest::with_trusted_pubkeys(vec![[0x11u8; 32]]);
    let non_finite_values = [f64::NAN, f64::INFINITY, f64::NEG_INFINITY];
    for bad in non_finite_values {
        let mut m1 = base_manifest.clone();
        m1.max_delta_norm = bad;
        assert!(
            m1.try_digest_hex().is_err(),
            "try_digest_hex deve rejeitar max_delta_norm={bad}"
        );

        let mut m2 = base_manifest.clone();
        m2.max_budget_ratio = bad;
        assert!(
            m2.try_digest_hex().is_err(),
            "try_digest_hex deve rejeitar max_budget_ratio={bad}"
        );

        let mut m3 = base_manifest.clone();
        m3.max_forgetting_tolerance = bad;
        assert!(
            m3.try_digest_hex().is_err(),
            "try_digest_hex deve rejeitar max_forgetting_tolerance={bad}"
        );

        let mut m4 = base_manifest.clone();
        m4.max_cumulative_delta_norm = bad;
        assert!(
            m4.try_digest_hex().is_err(),
            "try_digest_hex deve rejeitar max_cumulative_delta_norm={bad}"
        );

        let mut m5 = base_manifest.clone();
        m5.delta_tolerance = bad;
        assert!(
            m5.try_digest_hex().is_err(),
            "try_digest_hex deve rejeitar delta_tolerance={bad}"
        );
    }

    // 3. String não-NFC (NFD: 'e' + U+0301) deve falhar fechado em try_digest_hex().
    let mut non_nfc_manifest = base_manifest.clone();
    non_nfc_manifest.allowed_scopes = vec!["scope_e\u{0301}".to_string()];
    assert!(
        non_nfc_manifest.try_digest_hex().is_err(),
        "try_digest_hex deve rejeitar strings fora da forma normal Unicode NFC"
    );

    let mut non_nfc_path_manifest = base_manifest.clone();
    non_nfc_path_manifest.agi_kernel_lib_path = Some(PathBuf::from("/tmp/ke\u{0301}rnel.so"));
    assert!(
        non_nfc_path_manifest.try_digest_hex().is_err(),
        "try_digest_hex deve rejeitar agi_kernel_lib_path fora da forma normal Unicode NFC"
    );

    // 4. deny_unknown_fields em AuthorityPolicyManifest e PolicyStepDeltaBounds.
    let mut manifest_json = serde_json::to_value(&base_manifest).unwrap();
    manifest_json
        .as_object_mut()
        .unwrap()
        .insert("unexpected_field".to_string(), serde_json::json!(true));
    assert!(
        serde_json::from_value::<AuthorityPolicyManifest>(manifest_json).is_err(),
        "AuthorityPolicyManifest deve rejeitar campos desconhecidos"
    );

    let mut manifest_nested_json = serde_json::to_value(&base_manifest).unwrap();
    manifest_nested_json["step_delta_bounds"]
        .as_object_mut()
        .unwrap()
        .insert("extra_bound".to_string(), serde_json::json!(123));
    assert!(
        serde_json::from_value::<AuthorityPolicyManifest>(manifest_nested_json).is_err(),
        "PolicyStepDeltaBounds deve rejeitar campos desconhecidos"
    );

    // 5. deny_unknown_fields em KeyRegistryFile via EvaluatorKeyRegistry::load_from_json_file.
    let key_registry_path = dir.join("key_registry_unknown.json");
    std::fs::write(
        &key_registry_path,
        serde_json::json!({
            "trusted_pubkeys": ["11".repeat(32)],
            "revoked_pubkeys": [],
            "rogue_field": "injected"
        })
        .to_string(),
    )
    .unwrap();
    assert!(
        EvaluatorKeyRegistry::load_from_json_file(&key_registry_path).is_err(),
        "KeyRegistryFile deve rejeitar campos desconhecidos"
    );

    // 6. deny_unknown_fields em EvaluationReceipt e suas structs aninhadas.
    let mut constraints = BTreeMap::new();
    constraints.insert("safety".to_string(), VerificationOutcome::Pass);
    let receipt = EvaluationReceipt {
        benchmark_suite_digest: "c".repeat(64),
        budget_ratio_e6: 100_000,
        checkpoint_digest: "a".repeat(64),
        constitutional_envelope: ConstitutionalEnvelopeSummary {
            allowed_capability_scope: vec!["model.update".to_string()],
            max_weight_delta_bps: 5000,
            observed_weight_delta_bps: 250,
            requested_capability_scope: vec!["model.update".to_string()],
            within_constitutional_bounds: true,
        },
        constraint_outcomes: constraints,
        delta_norm_e6: 50_000,
        evaluator_key_id: "eval-kms-1".to_string(),
        evaluator_pubkey_hex: "22".repeat(32),
        forgetting_estimate_e6: 10_000,
        guardrail_policy_delta: GuardrailPolicyDeltaSummary {
            previous_min_quorum: 2,
            previous_required_invariants: vec!["INV-ARKHE-15".to_string()],
            proposed_min_quorum: 2,
            proposed_required_invariants: vec!["INV-ARKHE-15".to_string()],
            weakens_rejecting_guardrail: false,
        },
        issued_at: 1_700_000_000,
        metacognitive_profile: MetacognitiveProfile {
            metacognitive_accuracy: VerificationOutcome::Pass,
            error_recovery: VerificationOutcome::Pass,
        },
        parent_digest: "b".repeat(64),
        receipt_id: "eval-test-1".to_string(),
        schema_version: RECEIPT_SCHEMA_VERSION.to_string(),
        step_metrics: StepMetricsSummary {
            entropy_e6: 1_000_000,
            loss_after_e6: 100_000,
            loss_before_e6: 120_000,
            loss_delta_e6: -20_000,
            weight_norm_e6: 2_000_000,
        },
        signature_hex: "00".repeat(64),
    };

    let mut receipt_json = serde_json::to_value(&receipt).unwrap();
    receipt_json
        .as_object_mut()
        .unwrap()
        .insert("extra_receipt_field".to_string(), serde_json::json!(1));
    assert!(
        serde_json::from_value::<EvaluationReceipt>(receipt_json).is_err(),
        "EvaluationReceipt deve rejeitar campos desconhecidos"
    );

    for nested_key in [
        "step_metrics",
        "guardrail_policy_delta",
        "constitutional_envelope",
    ] {
        let mut nested_json = serde_json::to_value(&receipt).unwrap();
        nested_json[nested_key]
            .as_object_mut()
            .unwrap()
            .insert("unknown_nested".to_string(), serde_json::json!("x"));
        assert!(
            serde_json::from_value::<EvaluationReceipt>(nested_json).is_err(),
            "EvaluationReceipt.{nested_key} deve rejeitar campos desconhecidos"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}
