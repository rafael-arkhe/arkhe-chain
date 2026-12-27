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

#[tokio::test]
async fn broker_daemon_ipc_rejects_unknown_command_fields_oversized_lines_and_invalid_utf8() {
    use arkhe_broker_daemon::kill_switch::{KillSwitchResponse, MAX_KILL_SWITCH_IPC_LINE_BYTES};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;

    let dir = std::env::temp_dir().join(format!(
        "arkhe-broker-ipc-hardening-test-{}",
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
        Arc::new(KillSwitchController::open(&db_path, InitialKillSwitchMode::Open).unwrap());
    let driver = Arc::new(OsPreemptionDriver);
    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let server = serve_unix_socket(
        &socket_path,
        vec![current_uid],
        Arc::clone(&controller),
        driver,
        shutdown_rx,
    )
    .await
    .unwrap();

    // 1. Comando com campo desconhecido deve ser rejeitado por #[serde(deny_unknown_fields)].
    {
        let mut stream = UnixStream::connect(&socket_path).await.unwrap();
        stream
            .write_all(b"{\"command\":\"status\",\"unknown_extra\":true}\n")
            .await
            .unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let resp: KillSwitchResponse = serde_json::from_str(line.trim()).unwrap();
        assert!(!resp.ok);
        let err = resp.error.expect("expected decode error for unknown field");
        assert!(
            err.contains("unknown field"),
            "unexpected error for unknown field: {err}"
        );
    }

    // 2. Linha IPC excedendo MAX_KILL_SWITCH_IPC_LINE_BYTES deve ser rejeitada fail-closed sem engajar o kill switch.
    {
        let mut stream = UnixStream::connect(&socket_path).await.unwrap();
        let oversized = format!(
            "{{\"command\":\"engage\",\"reason\":\"{}\"}}\n",
            "a".repeat(MAX_KILL_SWITCH_IPC_LINE_BYTES + 64)
        );
        let _ = stream.write_all(oversized.as_bytes()).await;
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let resp: KillSwitchResponse = serde_json::from_str(line.trim()).unwrap();
        assert!(!resp.ok);
        let err = resp
            .error
            .expect("expected size limit error for oversized IPC line");
        assert!(
            err.contains("exceeded maximum size"),
            "unexpected error for oversized line: {err}"
        );
        assert!(
            !controller.is_engaged(),
            "oversized engage command must not mutate kill switch state"
        );
    }

    // 3. Payload com UTF-8 inválido deve ser rejeitado fail-closed.
    {
        let mut stream = UnixStream::connect(&socket_path).await.unwrap();
        stream
            .write_all(b"{\"command\":\"status\"}\xff\xfe\n")
            .await
            .unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let resp: KillSwitchResponse = serde_json::from_str(line.trim()).unwrap();
        assert!(!resp.ok);
        let err = resp
            .error
            .expect("expected UTF-8 validation error for invalid bytes");
        assert!(
            err.contains("UTF-8"),
            "unexpected error for invalid UTF-8: {err}"
        );
    }

    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn send_unix_command_rejects_unknown_response_fields_invalid_utf8_and_oversized_lines() {
    use arkhe_broker_daemon::kill_switch::MAX_KILL_SWITCH_IPC_LINE_BYTES;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    let dir = std::env::temp_dir().join(format!(
        "arkhe-broker-client-hardening-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let oversized_resp = format!(
        "{{\"ok\":true,\"engaged\":false,\"operator\":\"{}\",\"epoch\":1,\"preempted_operations\":[],\"error\":null}}\n",
        "x".repeat(MAX_KILL_SWITCH_IPC_LINE_BYTES + 64)
    );
    let cases: [(&str, Vec<u8>, &str); 3] = [
        (
            "unknown_field",
            b"{\"ok\":true,\"engaged\":false,\"operator\":\"ops\",\"epoch\":1,\"preempted_operations\":[],\"error\":null,\"unknown_extra\":true}\n".to_vec(),
            "unknown field",
        ),
        (
            "invalid_utf8",
            b"{\"ok\":true,\"engaged\":false,\"operator\":\"\xff\xfe\",\"epoch\":1,\"preempted_operations\":[],\"error\":null}\n".to_vec(),
            "UTF-8",
        ),
        (
            "oversized_line",
            oversized_resp.into_bytes(),
            "exceeded maximum size",
        ),
    ];

    for (name, payload, expected_err) in cases {
        let sock_path = dir.join(format!("mock-{name}.sock"));
        let listener = UnixListener::bind(&sock_path).unwrap();
        let server_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (reader_half, mut writer_half) = stream.split();
            let mut reader = BufReader::new(reader_half);
            let mut req = String::new();
            let _ = reader.read_line(&mut req).await;
            let _ = writer_half.write_all(&payload).await;
        });

        let err = send_unix_command(&sock_path, &KillSwitchCommand::Status)
            .await
            .expect_err(&format!("expected client rejection for case {name}"));
        assert!(
            err.contains(expected_err),
            "case {name}: expected error containing '{expected_err}', got '{err}'"
        );
        let _ = server_task.await;
    }

    let _ = std::fs::remove_dir_all(&dir);
}
