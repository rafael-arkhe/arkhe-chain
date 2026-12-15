use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use arkhe_attestation_daemon::{
    send_ipc_command, serve_unix_socket_with_shutdown, AttestationIpcCommand, AttestationLedger,
    IsolatedAttestationService, PersistedFormalState, DEFAULT_WINDOW_SECS,
};
use arkhe_health::ComponentStatus;
use arkhe_kernel::AttestedAgiState;
use ed25519_dalek::SigningKey;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::oneshot;

#[tokio::test]
async fn attestation_daemon_ipc_health_drain_wal_checkpoint_and_socket_cleanup() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("ledger.sqlite");
    let socket_path = tmp.path().join("attestation.sock");

    let ledger = AttestationLedger::open(&db_path).unwrap();
    ledger
        .seed_genesis_if_empty(
            "default",
            PersistedFormalState {
                state: AttestedAgiState {
                    safety_e6: 950_000,
                    utility_e6: 900_000,
                    capability_e6: 800_000,
                },
                violations: 0,
                committed_at: 1_770_000_000,
            },
        )
        .unwrap();

    let service = Arc::new(IsolatedAttestationService::new(
        SigningKey::from_bytes(&[0x42u8; 32]),
        ledger,
        DEFAULT_WINDOW_SECS,
    ));

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let sock_srv = socket_path.clone();
    let svc_srv = Arc::clone(&service);
    let server_handle = tokio::spawn(async move {
        serve_unix_socket_with_shutdown(
            &sock_srv,
            svc_srv,
            async move {
                let _ = shutdown_rx.await;
            },
            Duration::from_secs(5),
        )
        .await
    });

    for _ in 0..40 {
        if socket_path.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(socket_path.exists());

    // 1. Live Health IPC probe reports ready=true with ledger and draining checks.
    let resp = send_ipc_command(&socket_path, &AttestationIpcCommand::Health)
        .await
        .expect("health IPC response");
    assert!(resp.ok);
    let health = resp.health.expect("structured arkhe-health payload");
    assert!(health.alive);
    assert!(health.ready);
    assert_eq!(
        health.components.get("ledger"),
        Some(&ComponentStatus::Ready)
    );
    assert_eq!(
        health.components.get("draining"),
        Some(&ComponentStatus::Ready)
    );

    // 2. Keep an active IPC connection open when shutdown triggers and verify it drains cleanly.
    let mut inflight = UnixStream::connect(&socket_path).await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let _ = shutdown_tx.send(());
    tokio::time::sleep(Duration::from_millis(40)).await;

    let cmd = serde_json::to_vec(&AttestationIpcCommand::GetPublicKey).unwrap();
    inflight.write_all(&cmd).await.unwrap();
    inflight.write_all(b"\n").await.unwrap();
    inflight.shutdown().await.unwrap();
    let mut reader = BufReader::new(inflight);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    let drained_resp: arkhe_attestation_daemon::AttestationIpcResponse =
        serde_json::from_str(line.trim()).unwrap();
    assert!(drained_resp.ok);
    assert!(drained_resp.verifying_key_hex.is_some());

    server_handle.await.unwrap().expect("clean server shutdown");

    // 3. Socket file must be deleted and WAL truncated cleanly.
    assert!(
        !socket_path.exists(),
        "Unix socket file must be removed on graceful shutdown"
    );
    let wal_path = db_path.with_extension("sqlite-wal");
    if wal_path.exists() {
        assert_eq!(
            std::fs::metadata(&wal_path).unwrap().len(),
            0,
            "SQLite WAL must be truncated after shutdown checkpoint"
        );
    }
}

#[tokio::test]
async fn attestation_daemon_binary_exits_zero_on_sigterm_and_cleans_socket() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("daemon.sqlite");
    let key_path = tmp.path().join("daemon.key");
    let socket_path = tmp.path().join("daemon.sock");

    let mut child = Command::new(env!("CARGO_BIN_EXE_arkhe-attestation-daemon"))
        .arg("--socket")
        .arg(&socket_path)
        .arg("--db-path")
        .arg(&db_path)
        .arg("--key-path")
        .arg(&key_path)
        .spawn()
        .expect("spawn arkhe-attestation-daemon");

    let mut ready = false;
    for _ in 0..80 {
        if let Ok(resp) = send_ipc_command(&socket_path, &AttestationIpcCommand::Health).await {
            if resp.ok {
                ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(ready, "daemon did not become ready in time");

    let pid = child.id().to_string();
    let kill_status = Command::new("kill")
        .arg("-TERM")
        .arg(&pid)
        .status()
        .expect("send SIGTERM to daemon");
    assert!(kill_status.success());

    let exit_status = tokio::task::spawn_blocking(move || child.wait())
        .await
        .unwrap()
        .expect("wait for daemon exit");
    assert!(
        exit_status.success(),
        "daemon must exit with status 0 on SIGTERM, got {exit_status:?}"
    );
    assert!(
        !socket_path.exists(),
        "daemon must remove its Unix socket file on SIGTERM exit"
    );
}
