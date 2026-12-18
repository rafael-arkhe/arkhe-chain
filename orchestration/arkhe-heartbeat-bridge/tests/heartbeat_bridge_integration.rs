#![cfg(unix)]

use arkhe_heartbeat_bridge::{
    send_daemon_command, HeartbeatBridge, InMemoryXClockSource, RelayOutcome,
    SimulatedSafetyPlaneContract,
};
use arkhe_kernel::kill_switch_model::{EStopState, REJECTED_AUTHORITY_VIOLATION};
use arkhe_safety_daemon::{
    active_stop::ActiveStopConfig,
    ipc::{serve_unix_socket, SafetyIpcCommand, SafetyPlaneConfig, SafetyPlaneEngine},
    watchdog::{MockMonotonicClock, WatchdogThresholds},
};
use arkhe_safety_protocol::{CanonicalSafetyCommand, CanonicalSafetyReceipt};
use ed25519_dalek::SigningKey;
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

fn unique_dir(prefix: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test]
async fn bridge_updates_safety_plane_sol_and_relayer_stop_triggers_daemon_fail_closed() {
    let dir = unique_dir("arkhe-hb-bridge");
    let sock = dir.join("safety.sock");
    let uid = unsafe { libc::geteuid() };

    let bridge_key = SigningKey::from_bytes(&[0x71u8; 32]);
    let receipt_key = SigningKey::from_bytes(&[0x72u8; 32]);
    let clock = Arc::new(MockMonotonicClock::new(1_000_000_000));
    let (daemon_journal, _daemon_writer) = arkhe_safety_daemon::audit::AuditJournalHandle::spawn(
        dir.join("daemon-audit.ndjson"),
        receipt_key.clone(),
        arkhe_safety_daemon::audit::DEFAULT_AUDIT_QUEUE_CAPACITY,
    )
    .unwrap();
    let engine = Arc::new(
        SafetyPlaneEngine::new(
            SafetyPlaneConfig {
                arkhe_uids: vec![uid],
                operator_uids: vec![uid.saturating_add(1)],
                limits: HashMap::new(),
                initial_joints: vec![],
                verifying_key: None,
                watchdog_thresholds: WatchdogThresholds {
                    tick_warning_ns: 50_000_000_000,
                    active_stop_ns: 100_000_000_000,
                    de_energize_ns: 200_000_000_000,
                },
                active_stop_config: ActiveStopConfig::default(),
                pinned_cpu: None,
                capabilities: vec![],
            },
            clock.clone(),
            receipt_key.clone(),
            daemon_journal,
        )
        .unwrap()
        .with_heartbeat_bridge(vec![uid], bridge_key.verifying_key(), Some(5_000)),
    );

    let server = serve_unix_socket(&sock, engine.clone())
        .await
        .expect("serve safety daemon");

    let xclock = Arc::new(InMemoryXClockSource::new());
    let contract = Arc::new(SimulatedSafetyPlaneContract::new(
        "0x1111111111111111111111111111111111111111",
        10,
        1_700_000_100,
    ));

    let bridge = HeartbeatBridge::new(
        "arkhe-heartbeat-bridge-test",
        bridge_key,
        &sock,
        5_000,
        xclock.clone(),
        contract.clone(),
    );

    // 1. xclock-heartbeat-supervisor emits ClockEndBlock tick #1 -> bridge invokes SafetyPlane.sol::recordHeartbeat
    //    and refreshes TTL on arkhe-safety-daemon.
    xclock
        .push_clock_end_block(101, 1_700_000_100, "block-hash-101")
        .unwrap();
    let outcome = bridge.relay_once().await.expect("relay tick 101");
    assert!(matches!(
        outcome,
        RelayOutcome::Relayed {
            juno_height: 101,
            ..
        }
    ));
    assert_eq!(contract.last_heartbeat_block_height(), 101);
    assert!(contract.is_heartbeat_fresh());
    assert_eq!(contract.recorded_calls().len(), 1);

    // 2. While relayer is active and TTL is fresh, pre_dispatch succeeds with verified Ed25519+BLAKE3 receipt.
    let pre_ok = send_daemon_command(
        &sock,
        Duration::from_millis(300),
        &CanonicalSafetyCommand::PreDispatch {
            intent_digest: "intent-fresh-1".into(),
            action: "DraftDocument".into(),
            principal: "agent-1".into(),
            policy_digest: None,
            semantic_payload: None,
        },
    )
    .await
    .expect("pre_dispatch while fresh");
    assert!(pre_ok.ok && pre_ok.allowed && pre_ok.onchain_heartbeat_fresh);
    let r1 = pre_ok.receipt.expect("signed pre_dispatch receipt");
    r1.verify(&receipt_key.verifying_key())
        .expect("valid Ed25519+BLAKE3 receipt");

    // 3. Relayer stops: monotonic clock advances past TTL (5_000 ms) -> daemon enters fail-closed state!
    clock.advance_ms(5_500);
    contract.set_block_timestamp(1_700_000_120);
    assert!(
        !contract.is_heartbeat_fresh(),
        "SafetyPlane.sol must report stale heartbeat after TTL"
    );

    let (state, _level) = engine.tick_watchdog();
    assert_eq!(
        state,
        EStopState::ActiveStop,
        "daemon must transition fail-closed to ActiveStop when on-chain heartbeat TTL expires"
    );

    let pre_denied = send_daemon_command(
        &sock,
        Duration::from_millis(300),
        &CanonicalSafetyCommand::PreDispatch {
            intent_digest: "intent-stale-2".into(),
            action: "DraftDocument".into(),
            principal: "agent-1".into(),
            policy_digest: None,
            semantic_payload: None,
        },
    )
    .await
    .expect("pre_dispatch after TTL expiry");
    assert!(!pre_denied.ok && !pre_denied.allowed && !pre_denied.onchain_heartbeat_fresh);
    let r2 = pre_denied.receipt.expect("signed rejection receipt");
    CanonicalSafetyReceipt::verify_chain(&[r1, r2], &receipt_key.verifying_key())
        .expect("BLAKE3 hash chain across receipts must verify");

    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn restricted_heartbeat_bridge_uid_cannot_disable_safety_or_modify_limits() {
    let bridge_uid = 42_001;
    let arkhe_uid = 1_000;
    let operator_uid = 2_000;

    let bridge_key = SigningKey::from_bytes(&[0x73u8; 32]);
    let receipt_key = SigningKey::from_bytes(&[0x74u8; 32]);
    let clock = Arc::new(MockMonotonicClock::new(1_000_000_000));
    let dir = unique_dir("arkhe-hb-restricted");
    let (daemon_journal, _daemon_writer) = arkhe_safety_daemon::audit::AuditJournalHandle::spawn(
        dir.join("restricted-audit.ndjson"),
        receipt_key.clone(),
        arkhe_safety_daemon::audit::DEFAULT_AUDIT_QUEUE_CAPACITY,
    )
    .unwrap();
    let engine = SafetyPlaneEngine::new(
        SafetyPlaneConfig {
            arkhe_uids: vec![arkhe_uid],
            operator_uids: vec![operator_uid],
            limits: HashMap::new(),
            initial_joints: vec![],
            verifying_key: None,
            watchdog_thresholds: WatchdogThresholds::default(),
            active_stop_config: ActiveStopConfig::default(),
            pinned_cpu: None,
            capabilities: vec![],
        },
        clock,
        receipt_key,
        daemon_journal,
    )
    .unwrap()
    .with_heartbeat_bridge(vec![bridge_uid], bridge_key.verifying_key(), Some(5_000));

    let disable_resp = engine.handle_command(
        bridge_uid,
        Some(999),
        SafetyIpcCommand::DisableSafety {
            reason: "malicious_bridge".into(),
        },
    );
    assert!(!disable_resp.ok);
    assert_eq!(disable_resp.code, REJECTED_AUTHORITY_VIOLATION);

    let modify_resp = engine.handle_command(
        bridge_uid,
        Some(999),
        SafetyIpcCommand::ModifyLimits {
            joint_id: Some("hip_left".into()),
            max_torque_nm: 9999.0,
        },
    );
    assert!(!modify_resp.ok);
    assert_eq!(modify_resp.code, REJECTED_AUTHORITY_VIOLATION);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn heartbeat_bridge_admin_server_serves_probes_and_metrics_on_loopback() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let registry = Arc::new(
        arkhe_health::HealthRegistry::new("arkhe-heartbeat-bridge").with_check(
            arkhe_health::SyncHealthCheck::new("heartbeat_relay", || true),
        ),
    );
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let (addr, handle) = arkhe_health::axum::spawn_loopback_admin_server(
        "127.0.0.1:0".parse().unwrap(),
        registry,
        shutdown_rx,
    )
    .await
    .unwrap();

    arkhe_observability::record_rpc_request(
        "arkhe-heartbeat-bridge",
        "relay_once",
        "ok",
        Duration::from_millis(3),
    );

    for (path, expected_substr) in [
        ("/healthz", "\"alive\":true"),
        ("/readyz", "\"ready\":true"),
        ("/metrics", "rpc_requests_total"),
    ] {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.unwrap();
        assert!(
            raw.starts_with("HTTP/1.1 200"),
            "rota {path} deve responder HTTP 200, obtido: {raw}"
        );
        assert!(
            raw.contains(expected_substr),
            "rota {path} deve conter {expected_substr}, obtido: {raw}"
        );
    }

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("admin server do heartbeat-bridge deve encerrar graciosamente")
        .unwrap();
}

#[tokio::test]
async fn daemon_updates_heartbeat_file_and_serves_sync_metrics() {
    use std::io::{Read, Write};

    let dir = unique_dir("arkhe-hb-probe");
    let sock = dir.join("safety.sock");
    let hb_file = dir.join("heartbeat-bridge.hb");
    let uid = unsafe { libc::geteuid() };

    let bridge_key = SigningKey::from_bytes(&[0x75u8; 32]);
    let receipt_key = SigningKey::from_bytes(&[0x76u8; 32]);
    let clock = Arc::new(MockMonotonicClock::new(1_000_000_000));
    let (daemon_journal, _daemon_writer) = arkhe_safety_daemon::audit::AuditJournalHandle::spawn(
        dir.join("probe-audit.ndjson"),
        receipt_key.clone(),
        arkhe_safety_daemon::audit::DEFAULT_AUDIT_QUEUE_CAPACITY,
    )
    .unwrap();
    let engine = Arc::new(
        SafetyPlaneEngine::new(
            SafetyPlaneConfig {
                arkhe_uids: vec![uid],
                operator_uids: vec![uid.saturating_add(1)],
                limits: HashMap::new(),
                initial_joints: vec![],
                verifying_key: None,
                watchdog_thresholds: WatchdogThresholds::default(),
                active_stop_config: ActiveStopConfig::default(),
                pinned_cpu: None,
                capabilities: vec![],
            },
            clock,
            receipt_key,
            daemon_journal,
        )
        .unwrap()
        .with_heartbeat_bridge(vec![uid], bridge_key.verifying_key(), Some(5_000)),
    );
    let server = serve_unix_socket(&sock, engine).await.unwrap();

    let xclock = Arc::new(InMemoryXClockSource::new());
    xclock
        .push_clock_end_block(201, 1_700_000_200, "block-hash-201")
        .unwrap();
    let contract = Arc::new(SimulatedSafetyPlaneContract::new(
        "0x2222222222222222222222222222222222222222",
        10,
        1_700_000_200,
    ));
    let bridge = Arc::new(HeartbeatBridge::new(
        "arkhe-heartbeat-bridge-probe",
        bridge_key,
        &sock,
        5_000,
        xclock,
        contract,
    ));

    // Reject non-loopback metrics bind address fail-closed.
    assert!(
        arkhe_observability::spawn_loopback_sync_metrics_server(
            "0.0.0.0:0",
            "arkhe-heartbeat-bridge"
        )
        .is_err(),
        "non-loopback metrics address must be rejected"
    );

    let metrics_handle = arkhe_observability::spawn_loopback_sync_metrics_server(
        "127.0.0.1:0",
        "arkhe-heartbeat-bridge",
    )
    .expect("spawn loopback metrics server");
    let metrics_addr = metrics_handle.local_addr();

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let readiness =
        arkhe_health::heartbeat::DaemonReadinessHandle::new_pending(Duration::from_secs(5), 3);
    let hb_clone = hb_file.clone();
    let bridge_clone = Arc::clone(&bridge);
    let loop_handle = tokio::spawn(async move {
        arkhe_heartbeat_bridge::run_bridge_loop(
            &bridge_clone,
            Duration::from_millis(50),
            Some(&hb_clone),
            readiness,
            shutdown_rx,
        )
        .await;
    });

    // Wait for at least one healthy cycle to write the heartbeat file.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let raw_hb = std::fs::read_to_string(&hb_file)
        .expect("heartbeat file must be written on healthy bridge cycles");
    let ts: u64 = raw_hb
        .trim()
        .parse()
        .expect("heartbeat file must contain unix timestamp");
    assert!(ts > 0);

    // Scrape /metrics over synchronous loopback listener.
    let mut stream = std::net::TcpStream::connect(metrics_addr).expect("connect metrics");
    stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(
        response.starts_with("HTTP/1.1 200 OK"),
        "expected 200 OK from /metrics, got: {response}"
    );
    assert!(
        response.contains("http_requests_total"),
        "expected Prometheus metrics exposition, got: {response}"
    );

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), loop_handle)
        .await
        .expect("run_bridge_loop must stop on shutdown")
        .expect("loop join");
    metrics_handle.shutdown();
    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn heartbeat_bridge_readyz_trips_on_error_threshold() {
    use arkhe_heartbeat_bridge::{BridgeError, XClockHeartbeatState, XClockSource};
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct ToggleableXClockSource {
        inner: Arc<InMemoryXClockSource>,
        failing: AtomicBool,
    }

    #[async_trait::async_trait]
    impl XClockSource for ToggleableXClockSource {
        async fn fetch_heartbeat_state(&self) -> Result<XClockHeartbeatState, BridgeError> {
            if self.failing.load(Ordering::SeqCst) {
                return Err(BridgeError::XClockQuery("injected rpc failure".into()));
            }
            self.inner.fetch_heartbeat_state().await
        }
    }

    async fn get_readyz_status(addr: std::net::SocketAddr) -> u16 {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = "GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.unwrap();
        raw.lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0)
    }

    let dir = unique_dir("arkhe-hb-readyz-err");
    let sock = dir.join("safety.sock");
    let uid = unsafe { libc::geteuid() };

    let bridge_key = SigningKey::from_bytes(&[0x77u8; 32]);
    let receipt_key = SigningKey::from_bytes(&[0x78u8; 32]);
    let clock = Arc::new(MockMonotonicClock::new(1_000_000_000));
    let (daemon_journal, _daemon_writer) = arkhe_safety_daemon::audit::AuditJournalHandle::spawn(
        dir.join("err-audit.ndjson"),
        receipt_key.clone(),
        arkhe_safety_daemon::audit::DEFAULT_AUDIT_QUEUE_CAPACITY,
    )
    .unwrap();
    let engine = Arc::new(
        SafetyPlaneEngine::new(
            SafetyPlaneConfig {
                arkhe_uids: vec![uid],
                operator_uids: vec![uid.saturating_add(1)],
                limits: HashMap::new(),
                initial_joints: vec![],
                verifying_key: None,
                watchdog_thresholds: WatchdogThresholds::default(),
                active_stop_config: ActiveStopConfig::default(),
                pinned_cpu: None,
                capabilities: vec![],
            },
            clock,
            receipt_key,
            daemon_journal,
        )
        .unwrap()
        .with_heartbeat_bridge(vec![uid], bridge_key.verifying_key(), Some(5_000)),
    );
    let server = serve_unix_socket(&sock, engine).await.unwrap();

    let inner_xclock = Arc::new(InMemoryXClockSource::new());
    inner_xclock
        .push_clock_end_block(301, 1_700_000_300, "block-hash-301")
        .unwrap();
    let xclock = Arc::new(ToggleableXClockSource {
        inner: Arc::clone(&inner_xclock),
        failing: AtomicBool::new(false),
    });
    let contract = Arc::new(SimulatedSafetyPlaneContract::new(
        "0x3333333333333333333333333333333333333333",
        10,
        1_700_000_300,
    ));
    let bridge = Arc::new(HeartbeatBridge::new(
        "arkhe-heartbeat-bridge-err-test",
        bridge_key,
        &sock,
        5_000,
        xclock.clone(),
        contract,
    ));

    let readiness =
        arkhe_health::heartbeat::DaemonReadinessHandle::new_pending(Duration::from_secs(5), 2);
    let registry = Arc::new(
        arkhe_health::HealthRegistry::new("arkhe-heartbeat-bridge").with_check(
            arkhe_health::heartbeat::DaemonReadinessCheck::new(
                "heartbeat_relay",
                Arc::clone(&readiness),
            ),
        ),
    );
    let (admin_shutdown_tx, admin_shutdown_rx) = tokio::sync::watch::channel(false);
    let (addr, admin_handle) = arkhe_health::axum::spawn_loopback_admin_server(
        "127.0.0.1:0".parse().unwrap(),
        registry,
        admin_shutdown_rx,
    )
    .await
    .unwrap();

    // 1. Pendente antes do primeiro ciclo saudável -> HTTP 503.
    assert_eq!(get_readyz_status(addr).await, 503);

    // 2. Inicia o loop com fonte saudável -> /readyz retorna HTTP 200.
    let (loop_shutdown_tx, loop_shutdown_rx) = tokio::sync::watch::channel(false);
    let bridge_clone = Arc::clone(&bridge);
    let readiness_clone = Arc::clone(&readiness);
    let loop_handle = tokio::spawn(async move {
        arkhe_heartbeat_bridge::run_bridge_loop(
            &bridge_clone,
            Duration::from_millis(50),
            None,
            readiness_clone,
            loop_shutdown_rx,
        )
        .await;
    });

    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(get_readyz_status(addr).await, 200);

    // 3. Injeta falhas consecutivas >= limiar (2) -> /readyz derruba para HTTP 503.
    xclock.failing.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(180)).await;
    assert_eq!(get_readyz_status(addr).await, 503);

    // 4. Restaura fonte saudável -> /readyz recupera para HTTP 200.
    xclock.failing.store(false, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(get_readyz_status(addr).await, 200);

    // 5. Shutdown marca draining -> /readyz retorna HTTP 503.
    let _ = loop_shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), loop_handle)
        .await
        .expect("run_bridge_loop must exit on shutdown")
        .unwrap();
    assert_eq!(get_readyz_status(addr).await, 503);

    let _ = admin_shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), admin_handle).await;
    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
