use arkhe_barrier::container::OsPreemptionDriver;
use arkhe_broker_daemon::kill_switch::{
    send_unix_command, serve_unix_socket, KillSwitchCommand, KillSwitchController,
};
use arkhe_kernel::broker_sqlite::InitialKillSwitchMode;
use std::os::unix::fs::MetadataExt;
use std::sync::Arc;

#[tokio::test]
async fn broker_daemon_ipc_health_and_check_health_cli() {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-broker-health-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("kill_switch.sqlite");
    let socket_path = dir.join("kill_switch.sock");

    let current_uid = std::fs::metadata("/proc/self").unwrap().uid();
    let controller =
        Arc::new(KillSwitchController::open(&db_path, InitialKillSwitchMode::Halted).unwrap());
    let driver = Arc::new(OsPreemptionDriver);
    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let server = serve_unix_socket(
        &socket_path,
        vec![current_uid],
        controller,
        driver,
        shutdown_rx,
    )
    .await
    .unwrap();

    let resp = send_unix_command(&socket_path, &KillSwitchCommand::Health)
        .await
        .unwrap();
    assert!(resp.ok);

    let bin = env!("CARGO_BIN_EXE_arkhe-broker-daemon");
    let ok_out = tokio::process::Command::new(bin)
        .arg("--check-health")
        .arg("--socket")
        .arg(&socket_path)
        .output()
        .await
        .unwrap();
    assert!(
        ok_out.status.success(),
        "expected exit 0 for healthy broker daemon, stderr={}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(json["ready"], true);

    server.abort();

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

#[tokio::test]
async fn broker_daemon_loopback_metrics_exposes_rpc_samples_after_ipc() {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let dir = std::env::temp_dir().join(format!(
        "arkhe-broker-metrics-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("kill_switch.sqlite");
    let socket_path = dir.join("kill_switch.sock");

    let metrics_handle = arkhe_observability::bootstrap_daemon_metrics_sync(
        "arkhe-broker-daemon",
        Some("127.0.0.1:0"),
    )
    .expect("bootstrap_daemon_metrics_sync")
    .expect("metrics handle");
    let metrics_addr = metrics_handle.local_addr();

    let current_uid = std::fs::metadata("/proc/self").unwrap().uid();
    let controller =
        Arc::new(KillSwitchController::open(&db_path, InitialKillSwitchMode::Halted).unwrap());
    let driver = Arc::new(OsPreemptionDriver);
    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let server = serve_unix_socket(
        &socket_path,
        vec![current_uid],
        controller,
        driver,
        shutdown_rx,
    )
    .await
    .unwrap();

    let resp = send_unix_command(&socket_path, &KillSwitchCommand::Status)
        .await
        .unwrap();
    assert!(resp.ok);

    let mut stream = TcpStream::connect(metrics_addr).expect("connect to broker /metrics");
    stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut metrics_resp = String::new();
    stream.read_to_string(&mut metrics_resp).unwrap();
    assert!(metrics_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(metrics_resp.contains("rpc_requests_total"));
    assert!(metrics_resp.contains("rpc_server_duration_seconds_bucket"));
    assert!(metrics_resp.contains("service=\"arkhe-broker-daemon\""));
    assert!(metrics_resp.contains("rpc_method=\"kill_switch_status\""));

    server.abort();
    metrics_handle.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}
