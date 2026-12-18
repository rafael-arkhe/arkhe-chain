mod common;

use arkhe_safety_daemon::{
    active_stop::ActiveStopConfig,
    audit::{AuditJournalHandle, DEFAULT_AUDIT_QUEUE_CAPACITY},
    ipc::{send_ipc_command, serve_unix_socket, SafetyIpcCommand, SafetyPlaneConfig},
    watchdog::{SystemMonotonicClock, WatchdogThresholds},
};
use ed25519_dalek::SigningKey;
use std::{collections::HashMap, sync::Arc};

fn current_uid() -> u32 {
    #[cfg(unix)]
    unsafe {
        libc::geteuid()
    }
    #[cfg(not(unix))]
    {
        1000
    }
}

#[tokio::test]
async fn safety_daemon_ipc_health_and_check_health_cli() {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-safety-health-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let socket_path = dir.join("safety.sock");
    let uid = current_uid();
    let key = SigningKey::from_bytes(&[0x51u8; 32]);
    let (journal, _writer) = AuditJournalHandle::spawn(
        dir.join("audit.ndjson"),
        key.clone(),
        DEFAULT_AUDIT_QUEUE_CAPACITY,
    )
    .unwrap();

    let engine = Arc::new(
        common::build_test_engine(
            SafetyPlaneConfig {
                arkhe_uids: vec![],
                operator_uids: vec![uid],
                limits: HashMap::new(),
                initial_joints: vec![],
                verifying_key: None,
                watchdog_thresholds: WatchdogThresholds::default(),
                active_stop_config: ActiveStopConfig::default(),
                pinned_cpu: None,
                capabilities: vec![],
            },
            Arc::new(SystemMonotonicClock::new()),
            key,
            journal,
        )
        .unwrap(),
    );
    let server = serve_unix_socket(&socket_path, engine.clone())
        .await
        .unwrap();

    let resp = send_ipc_command(&socket_path, &SafetyIpcCommand::Health)
        .await
        .unwrap();
    assert!(resp.ok);

    let bin = env!("CARGO_BIN_EXE_arkhe-safety-daemon");
    let run_check_health = |socket: std::path::PathBuf| async move {
        tokio::task::spawn_blocking(move || {
            std::process::Command::new(bin)
                .arg("--check-health")
                .arg("--socket")
                .arg(&socket)
                .output()
        })
        .await
        .unwrap()
        .unwrap()
    };

    let ok_out = run_check_health(socket_path.clone()).await;
    assert!(
        ok_out.status.success(),
        "expected exit 0 for healthy safety daemon, stderr={}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(json["ready"], true);

    // Transition safety plane into E-Stop degraded state -> --check-health must exit non-zero.
    let _ = send_ipc_command(
        &socket_path,
        &SafetyIpcCommand::TriggerEStop {
            reason: "probe test".into(),
        },
    )
    .await
    .unwrap();

    let degraded_resp = send_ipc_command(&socket_path, &SafetyIpcCommand::Health)
        .await
        .unwrap();
    assert!(!degraded_resp.ok);

    let degraded_out = run_check_health(socket_path.clone()).await;
    assert!(!degraded_out.status.success());

    server.abort();

    let missing = dir.join("missing.sock");
    let unreachable_out = run_check_health(missing).await;
    assert!(!unreachable_out.status.success());

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(not(feature = "sim-test-only"))]
#[tokio::test]
async fn safety_daemon_fail_closed_bridge_reports_degraded_without_sim_feature() {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-safety-health-failclosed-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let socket_path = dir.join("safety.sock");
    let uid = current_uid();
    let key = SigningKey::from_bytes(&[0x52u8; 32]);
    let (journal, _writer) = AuditJournalHandle::spawn(
        dir.join("audit.ndjson"),
        key.clone(),
        DEFAULT_AUDIT_QUEUE_CAPACITY,
    )
    .unwrap();

    // Sem driver injetado e com `default = []`, `EtherCatHardwareEStopAdapter::new()`
    // instancia `FailClosedFsoePlcBridge`, mantendo o binário de produção fail-closed.
    let engine = Arc::new(
        arkhe_safety_daemon::ipc::SafetyPlaneEngine::new(
            SafetyPlaneConfig {
                arkhe_uids: vec![],
                operator_uids: vec![uid],
                limits: HashMap::new(),
                initial_joints: vec![],
                verifying_key: None,
                watchdog_thresholds: WatchdogThresholds::default(),
                active_stop_config: ActiveStopConfig::default(),
                pinned_cpu: None,
                capabilities: vec![],
            },
            Arc::new(SystemMonotonicClock::new()),
            key,
            journal,
        )
        .unwrap(),
    );
    let _ = engine.tick_watchdog();
    let server = serve_unix_socket(&socket_path, engine).await.unwrap();

    let resp = send_ipc_command(&socket_path, &SafetyIpcCommand::Health)
        .await
        .unwrap();
    assert!(
        !resp.ok,
        "FailClosedFsoePlcBridge deve reportar estado degradado em default = []"
    );

    let bin = env!("CARGO_BIN_EXE_arkhe-safety-daemon");
    let sock = socket_path.clone();
    let degraded_out = tokio::task::spawn_blocking(move || {
        std::process::Command::new(bin)
            .arg("--check-health")
            .arg("--socket")
            .arg(&sock)
            .output()
    })
    .await
    .unwrap()
    .unwrap();
    assert!(
        !degraded_out.status.success(),
        "--check-health deve sair com código não-zero sob FailClosedFsoePlcBridge"
    );
    assert!(
        String::from_utf8_lossy(&degraded_out.stderr).contains("degraded"),
        "esperado diagnóstico de degradação no stderr, obtido: {}",
        String::from_utf8_lossy(&degraded_out.stderr)
    );

    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
