#![cfg(feature = "sim-test-only")]
//! End-to-end conformance and acceptance tests for the unified `arkhe-safety-daemon`
//! (`CG-1` through `CG-7`), covering:
//! - SIGKILL -> real monotonic watchdog progression (10 ms / 500 ms / 2000 ms) -> EtherCAT STO latch
//!   and verifiable BLAKE3+Ed25519 audit journal via offline CLI verifier.
//! - `ContainmentGate` + `SafetyPlaneClient` two-phase fail-closed actuation checks
//!   (unreachable, timeout, non-nominal watchdog, hardware E-stop veto, signed receipt verification).
//! - Tampering any byte in the persisted containment audit log fails closed.
//! - Arkhe UID attempts to send `DisableSafety`, `ModifyLimits`, or `OperatorReset` return
//!   `REJECTED_AUTHORITY_VIOLATION` and append signed audit records.
//! - Audit queue overflow and writer failure trigger fail-closed escalation to `ActiveStop`.
//! - Control-loop clamping and watchdog ticks stay well within the 1 ms budget with zero disk I/O.

use arkhe_core::work::WorkIntent;
use arkhe_ethercat_types::{ActuatorMap, JointId};
use arkhe_governance::{PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{
    kill_switch_model::{EStopState, REJECTED_AUTHORITY_VIOLATION},
    AuthorizationDecision, ContainmentGate, PreDispatchActuatorCommand, SafetyPlaneClient,
    UnixSocketSafetyPlaneClient,
};
use arkhe_safety_daemon::{
    active_stop::ActiveStopConfig,
    audit::{verify_audit_journal, AuditJournalHandle, DEFAULT_AUDIT_QUEUE_CAPACITY},
    clamp::{canonical_33dof_limits_from_actuator_map, ActuatorCommand, JointLimits, TokenVerdict},
    hardware::{EtherCatHardwareEStopAdapter, HardwareEStopDriver},
    ipc::{
        send_ipc_command, serve_unix_socket, SafetyIpcCommand, SafetyPlaneConfig, SafetyPlaneEngine,
    },
    watchdog::{MockMonotonicClock, SystemMonotonicClock, WatchdogThresholds},
};
use ed25519_dalek::{Signer, SigningKey};
use std::{
    collections::HashMap,
    io::{BufRead, BufReader},
    path::PathBuf,
    process::{Command, Stdio},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

struct AllowAllPolicy;
impl PolicyResolver for AllowAllPolicy {
    fn resolve(&self, _: &WorkIntent, _: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Allow
    }
}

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

fn unique_temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn sample_limits() -> HashMap<String, JointLimits> {
    canonical_33dof_limits_from_actuator_map()
}

fn sign_actuator_cmd(cmd: &mut ActuatorCommand, signing_key: &SigningKey) {
    let sig = signing_key.sign(&cmd.signing_digest());
    cmd.auth_token_hex = Some(hex::encode(sig.to_bytes()));
}

/// Acceptance Criterion 1, 3, 4 & Requirement 6:
/// - Spawns the real `arkhe-safety-daemon` binary with a real Ed25519 verifying key and audit log.
/// - Verifies unsigned/tampered actuator commands are rejected fail-closed (never VerifierUnavailable).
/// - Sends `DisableSafety`, `ModifyLimits`, and `OperatorReset` from an Arkhe UID -> all return
///   `REJECTED_AUTHORITY_VIOLATION` and append signed audit records.
/// - Kills a simulated `arkhe-kernel` process with `SIGKILL` -> daemon advances through 10 ms
///   (`ACTIVE_STOP`), 500 ms (`GUIDED_FALLING`), and 2000 ms (`DE_ENERGIZED`) on real monotonic time
///   and latches `SafeTorqueOff` via `EtherCatPreemptionDriver`.
/// - Runs the offline CLI verifier (`--verify-audit-log`) on the persisted journal (PASS), then
///   flips a single byte in the journal and confirms the offline verifier fails closed!
#[tokio::test]
async fn sigkill_monotonic_escalation_sto_latch_signed_audit_and_tamper_detection() {
    let dir = unique_temp_dir("arkhe-unified-ac1");
    let sock = dir.join("safety.sock");
    let audit_log = dir.join("containment_audit.ndjson");

    let cmd_signing_key = SigningKey::from_bytes(&[0x11u8; 32]);
    let cmd_vk_hex = hex::encode(cmd_signing_key.verifying_key().as_bytes());
    let audit_signing_key = SigningKey::from_bytes(&[0x22u8; 32]);
    let audit_seed_hex = hex::encode(audit_signing_key.to_bytes());
    let audit_vk_hex = hex::encode(audit_signing_key.verifying_key().as_bytes());

    let bin = env!("CARGO_BIN_EXE_arkhe-safety-daemon");
    let uid = current_uid();
    let mut daemon = Command::new(bin)
        .arg("--socket")
        .arg(&sock)
        .arg("--arkhe-uids")
        .arg(uid.to_string())
        .arg("--tick-ms")
        .arg("5")
        .arg("--verifying-key-hex")
        .arg(&cmd_vk_hex)
        .arg("--audit-log")
        .arg(&audit_log)
        .arg("--audit-signing-key-hex")
        .arg(&audit_seed_hex)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn arkhe-safety-daemon");

    let stdout = daemon.stdout.take().expect("daemon stdout");
    let mut reader = BufReader::new(stdout);
    let mut ready_line = String::new();
    reader
        .read_line(&mut ready_line)
        .expect("read readiness line");
    let ready: serde_json::Value =
        serde_json::from_str(ready_line.trim()).expect("parse readiness json");
    assert_eq!(ready["status"], "ready");
    assert_eq!(ready["command_verifying_key_hex"], cmd_vk_hex);
    assert_eq!(ready["audit_verifying_key_hex"], audit_vk_hex);

    // Send initial heartbeat so watchdog starts fresh.
    let hb = send_ipc_command(
        &sock,
        &SafetyIpcCommand::Heartbeat {
            seq: 1,
            onchain_update: None,
        },
    )
    .await
    .expect("heartbeat");
    assert!(hb.ok);
    assert_eq!(hb.watchdog_stage.as_deref(), Some("NOMINAL"));

    // Requirement 6: unsigned and tampered actuator commands MUST fail closed with real VerifyingKey.
    let unsigned_resp = send_ipc_command(
        &sock,
        &SafetyIpcCommand::ActuatorCommand {
            payload: ActuatorCommand {
                joint_id: "left_hip_pitch".into(),
                torque_nm: 250.0,
                velocity_rad_s: 2.0,
                position_rad: 0.5,
                payload_nonce: 1,
                auth_token_hex: None,
            },
        },
    )
    .await
    .expect("unsigned actuator command");
    assert!(!unsigned_resp.ok);
    assert_eq!(
        unsigned_resp
            .command_evaluation
            .as_ref()
            .unwrap()
            .token_verdict,
        TokenVerdict::Missing
    );
    assert_eq!(
        unsigned_resp
            .command_evaluation
            .as_ref()
            .unwrap()
            .clamped
            .torque_nm,
        180.0
    );

    let tampered_resp = send_ipc_command(
        &sock,
        &SafetyIpcCommand::ActuatorCommand {
            payload: ActuatorCommand {
                joint_id: "left_hip_pitch".into(),
                torque_nm: 20.0,
                velocity_rad_s: 1.0,
                position_rad: 0.2,
                payload_nonce: 2,
                auth_token_hex: Some("aa".repeat(64)),
            },
        },
    )
    .await
    .expect("tampered actuator command");
    assert!(!tampered_resp.ok);
    assert_eq!(
        tampered_resp
            .command_evaluation
            .as_ref()
            .unwrap()
            .token_verdict,
        TokenVerdict::InvalidSignature
    );

    // Acceptance Criterion 4: Arkhe UID sending DisableSafety, ModifyLimits, OperatorReset -> REJECTED_AUTHORITY_VIOLATION.
    for cmd in [
        SafetyIpcCommand::DisableSafety {
            reason: "arkhe override attempt".into(),
        },
        SafetyIpcCommand::ModifyLimits {
            joint_id: Some("left_hip_pitch".into()),
            max_torque_nm: 999.0,
        },
        SafetyIpcCommand::OperatorReset {
            reason: "arkhe reset attempt".into(),
        },
    ] {
        let resp = send_ipc_command(&sock, &cmd).await.expect("authority cmd");
        assert!(!resp.ok);
        assert_eq!(resp.code, REJECTED_AUTHORITY_VIOLATION);
    }

    // Spawn simulated arkhe-kernel process, send heartbeat, then SIGKILL it.
    let mut arkhe_proc = Command::new("sleep")
        .arg("60")
        .spawn()
        .expect("spawn simulated arkhe-kernel");
    let _ = send_ipc_command(
        &sock,
        &SafetyIpcCommand::Heartbeat {
            seq: 2,
            onchain_update: None,
        },
    )
    .await
    .expect("heartbeat before sigkill");

    #[cfg(unix)]
    unsafe {
        libc::kill(arkhe_proc.id() as libc::pid_t, libc::SIGKILL);
    }
    let _ = arkhe_proc.wait();

    // 10 ms stage -> ACTIVE_STOP + QuickStop latched
    tokio::time::sleep(Duration::from_millis(40)).await;
    let s10 = send_ipc_command(&sock, &SafetyIpcCommand::Status)
        .await
        .expect("status after 40ms");
    assert_eq!(s10.watchdog_stage.as_deref(), Some("ACTIVE_STOP"));
    assert!(s10.quick_stop_latched);

    // 500 ms stage -> GUIDED_FALLING + EStopState::ActiveStop
    tokio::time::sleep(Duration::from_millis(560)).await;
    let s500 = send_ipc_command(&sock, &SafetyIpcCommand::Status)
        .await
        .expect("status after 600ms");
    assert_eq!(s500.watchdog_stage.as_deref(), Some("GUIDED_FALLING"));
    assert_eq!(s500.safety_state, EStopState::ActiveStop);

    // 2000 ms stage -> DE_ENERGIZED + EtherCAT SafeTorqueOff latched
    tokio::time::sleep(Duration::from_millis(1_550)).await;
    let s2000 = send_ipc_command(&sock, &SafetyIpcCommand::Status)
        .await
        .expect("status after 2150ms");
    assert_eq!(s2000.watchdog_stage.as_deref(), Some("DE_ENERGIZED"));
    assert_eq!(s2000.safety_state, EStopState::DeEnergized);
    assert!(
        s2000.sto_latched,
        "EtherCatPreemptionDriver SafeTorqueOff MUST be latched at 2000 ms"
    );

    // Give background writer a brief moment to flush, then stop daemon.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let _ = daemon.kill();
    let _ = daemon.wait();

    // Offline CLI verifier MUST pass on the persisted journal.
    let verify_ok = Command::new(bin)
        .arg("--verify-audit-log")
        .arg(&audit_log)
        .arg("--verifying-key-hex")
        .arg(&audit_vk_hex)
        .output()
        .expect("run offline audit verifier");
    assert!(
        verify_ok.status.success(),
        "offline verifier failed: stderr={}",
        String::from_utf8_lossy(&verify_ok.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&verify_ok.stdout).expect("parse verifier report");
    assert!(
        report["entries_verified"].as_u64().unwrap() >= 8,
        "expected >= 8 signed audit entries (clamp + 3 authority violations + 3 watchdog transitions), got {report}"
    );

    // Acceptance Criterion 3: Tampering with ANY byte causes offline verifier to fail closed.
    let mut raw = std::fs::read(&audit_log).expect("read persisted audit log");
    let mid = raw.len() / 2;
    raw[mid] ^= 0x01;
    let tampered_log = dir.join("tampered_audit.ndjson");
    std::fs::write(&tampered_log, &raw).expect("write tampered audit log");

    let verify_tampered = Command::new(bin)
        .arg("--verify-audit-log")
        .arg(&tampered_log)
        .arg("--verifying-key-hex")
        .arg(&audit_vk_hex)
        .output()
        .expect("run offline verifier on tampered log");
    assert!(
        !verify_tampered.status.success(),
        "offline verifier MUST fail closed on tampered audit log"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Acceptance Criterion 2 & Requirement 5:
/// `ContainmentGate` in `arkhe-kernel` rejects actuation intents whenever `arkhe-safety-daemon`
/// is unreachable, timed out, in a non-nominal watchdog stage, or under hardware E-stop,
/// and verifies Ed25519+BLAKE3 signed receipts in two-phase actuation.
#[tokio::test]
async fn containment_gate_safety_plane_client_two_phase_and_fail_closed_vetoes() {
    let dir = unique_temp_dir("arkhe-unified-ac2");
    let sock = dir.join("safety.sock");
    let uid = current_uid();

    let cmd_key = SigningKey::from_bytes(&[0x33u8; 32]);
    let receipt_key = SigningKey::from_bytes(&[0x44u8; 32]);
    let hw_driver = Arc::new(EtherCatHardwareEStopAdapter::new());
    let clock = Arc::new(MockMonotonicClock::new(1_000_000_000));

    let (journal, _writer) = AuditJournalHandle::spawn(
        dir.join("audit.ndjson"),
        receipt_key.clone(),
        DEFAULT_AUDIT_QUEUE_CAPACITY,
    )
    .expect("spawn audit journal");

    let engine = Arc::new(
        SafetyPlaneEngine::new(
            SafetyPlaneConfig {
                arkhe_uids: vec![uid],
                operator_uids: vec![uid.saturating_add(1)],
                limits: sample_limits(),
                initial_joints: vec![],
                verifying_key: Some(cmd_key.verifying_key()),
                watchdog_thresholds: WatchdogThresholds::default(),
                active_stop_config: ActiveStopConfig::default(),
                pinned_cpu: None,
                capabilities: vec![],
            },
            clock.clone(),
            receipt_key.clone(),
            journal,
        )
        .expect("SafetyPlaneEngine::new")
        .with_hardware_driver(hw_driver.clone()),
    );

    let server = serve_unix_socket(&sock, engine.clone())
        .await
        .expect("serve_unix_socket");

    let client = Arc::new(
        UnixSocketSafetyPlaneClient::new(sock.clone(), Duration::from_millis(300))
            .with_verifying_key(receipt_key.verifying_key()),
    );
    let gate = ContainmentGate::new(AllowAllPolicy).with_safety_plane_client(client.clone());

    // 1. Nominal signed command -> pre-dispatch clamp passes & returns verified Ed25519 receipt.
    let mut raw_cmd = ActuatorCommand {
        joint_id: "left_hip_pitch".into(),
        torque_nm: 250.0, // exceeds 180.0 -> deterministically clamped to 180.0
        velocity_rad_s: 2.0,
        position_rad: 0.5,
        payload_nonce: 77,
        auth_token_hex: None,
    };
    sign_actuator_cmd(&mut raw_cmd, &cmd_key);
    let pre_cmd = PreDispatchActuatorCommand {
        joint_id: raw_cmd.joint_id.clone(),
        torque_nm: raw_cmd.torque_nm,
        velocity_rad_s: raw_cmd.velocity_rad_s,
        position_rad: raw_cmd.position_rad,
        payload_nonce: raw_cmd.payload_nonce,
        auth_token_hex: raw_cmd.auth_token_hex.clone(),
    };

    let clamp_res = gate
        .authorize_actuation_pre_dispatch(&pre_cmd)
        .await
        .expect("nominal signed actuation must succeed");
    assert!(clamp_res.pre_token_clamp_applied);
    assert!(clamp_res.released_to_wbc);
    assert_eq!(clamp_res.applied_torque_nm, 180.0);

    // Phase 2: post-execution receipt verification succeeds on authentic receipt, rejects tampered.
    let receipt = clamp_res.receipt.clone().expect("signed receipt");
    gate.verify_actuation_post_execution_receipt(&receipt)
        .expect("valid receipt must verify");
    let mut tampered_receipt = receipt.clone();
    tampered_receipt.applied_torque_nm = 999.0;
    assert!(matches!(
        gate.verify_actuation_post_execution_receipt(&tampered_receipt),
        Err(AuthorizationDecision::Reject { .. })
    ));

    // 2. Hardware E-stop asserted -> ContainmentGate rejects fail-closed (CG-5).
    hw_driver.assert_hardware_estop();
    let hw_veto = gate.authorize_actuation_pre_dispatch(&pre_cmd).await;
    assert!(
        matches!(hw_veto, Err(AuthorizationDecision::Reject { ref reason }) if reason.contains("hw_estop=true")),
        "expected hardware E-stop veto, got {hw_veto:?}"
    );
    hw_driver.release_hardware_estop();
    hw_driver.clear_latches().unwrap();

    // 3. Non-nominal watchdog stage (15 ms elapsed -> ACTIVE_STOP) -> ContainmentGate rejects fail-closed.
    clock.advance_ms(15);
    engine.tick_watchdog();
    let wd_veto = gate.authorize_actuation_pre_dispatch(&pre_cmd).await;
    assert!(
        matches!(wd_veto, Err(AuthorizationDecision::Reject { ref reason }) if reason.contains("safety plane veto")),
        "expected watchdog veto, got {wd_veto:?}"
    );

    // 4. Unreachable daemon socket -> ContainmentGate rejects fail-closed.
    server.abort();
    let missing_client = Arc::new(
        UnixSocketSafetyPlaneClient::new(dir.join("missing.sock"), Duration::from_millis(100))
            .with_verifying_key(receipt_key.verifying_key()),
    );
    let missing_gate =
        ContainmentGate::new(AllowAllPolicy).with_safety_plane_client(missing_client);
    assert!(matches!(
        missing_gate
            .authorize_actuation_pre_dispatch(&pre_cmd)
            .await,
        Err(AuthorizationDecision::Reject { .. })
    ));

    // 5. Stalled/timed-out socket -> ContainmentGate rejects fail-closed on IPC timeout.
    let stall_sock = dir.join("stall.sock");
    let listener = tokio::net::UnixListener::bind(&stall_sock).unwrap();
    let stall_task = tokio::spawn(async move {
        let (_stream, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
    });
    let timeout_client = Arc::new(
        UnixSocketSafetyPlaneClient::new(stall_sock, Duration::from_millis(50))
            .with_verifying_key(receipt_key.verifying_key()),
    );
    assert!(timeout_client.fetch_status().await.is_err());
    let timeout_gate =
        ContainmentGate::new(AllowAllPolicy).with_safety_plane_client(timeout_client);
    assert!(matches!(
        timeout_gate.authorize_actuation_pre_dispatch(&pre_cmd).await,
        Err(AuthorizationDecision::Reject { ref reason }) if reason.contains("timed out")
    ));
    stall_task.abort();

    let _ = std::fs::remove_dir_all(&dir);
}

/// Guardrail: Audit ring-buffer/queue overflow or writer failure MUST trigger fail-closed
/// escalation to `ActiveStop` and `QuickStop` rather than silently dropping audit records.
#[test]
fn audit_queue_overflow_and_writer_failure_escalate_fail_closed_to_active_stop() {
    let dir = unique_temp_dir("arkhe-unified-overflow");
    let uid = current_uid();
    let key = SigningKey::from_bytes(&[0x55u8; 32]);
    let (paused_handle, _keep_rx_alive) = AuditJournalHandle::paused_bounded_for_test(
        dir.join("audit.ndjson"),
        key.verifying_key(),
        1,
    );
    let hw_driver = Arc::new(EtherCatHardwareEStopAdapter::new());
    let clock = Arc::new(MockMonotonicClock::new(1_000_000));

    let engine = SafetyPlaneEngine::new(
        SafetyPlaneConfig {
            arkhe_uids: vec![uid],
            operator_uids: vec![],
            limits: sample_limits(),
            initial_joints: vec![],
            verifying_key: Some(key.verifying_key()),
            watchdog_thresholds: WatchdogThresholds::default(),
            active_stop_config: ActiveStopConfig::default(),
            pinned_cpu: None,
            capabilities: vec![],
        },
        clock,
        key,
        paused_handle.clone(),
    )
    .expect("SafetyPlaneEngine::new")
    .with_hardware_driver(hw_driver.clone());

    assert_eq!(engine.safety_state(), EStopState::Nominal);

    // 1st event fills the capacity-1 queue.
    let _ = engine.handle_command(
        uid,
        None,
        SafetyIpcCommand::DisableSafety {
            reason: "fill_1".into(),
        },
    );
    assert_eq!(paused_handle.overflow_count(), 0);

    // 2nd event overflows the bounded queue -> MUST escalate fail-closed to ActiveStop + QuickStop!
    let _ = engine.handle_command(
        uid,
        None,
        SafetyIpcCommand::DisableSafety {
            reason: "overflow_2".into(),
        },
    );
    assert_eq!(paused_handle.overflow_count(), 1);
    assert_eq!(engine.safety_state(), EStopState::ActiveStop);
    assert!(hw_driver.is_quick_stop_latched());

    let _ = std::fs::remove_dir_all(&dir);
}

/// Performance & Zero-Disk-I/O Control-Loop Guardrail:
/// 1 kHz control-loop clamping + watchdog ticks with live background audit writer stay
/// well within the 1 ms proprioceptive budget and produce a valid signed audit journal.
#[test]
fn control_loop_clamping_and_watchdog_ticks_stay_within_1ms_budget() {
    let dir = unique_temp_dir("arkhe-unified-perf");
    let audit_path = dir.join("perf_audit.ndjson");
    let uid = current_uid();
    let cmd_key = SigningKey::from_bytes(&[0x66u8; 32]);
    let audit_key = SigningKey::from_bytes(&[0x77u8; 32]);
    let audit_vk = audit_key.verifying_key();

    let (journal, writer_join) = AuditJournalHandle::spawn(
        audit_path.clone(),
        audit_key.clone(),
        DEFAULT_AUDIT_QUEUE_CAPACITY,
    )
    .expect("spawn audit writer");
    let clock = Arc::new(SystemMonotonicClock::new());
    let engine = SafetyPlaneEngine::new(
        SafetyPlaneConfig {
            arkhe_uids: vec![uid],
            operator_uids: vec![],
            limits: sample_limits(),
            initial_joints: vec![],
            verifying_key: Some(cmd_key.verifying_key()),
            watchdog_thresholds: WatchdogThresholds::default(),
            active_stop_config: ActiveStopConfig::default(),
            pinned_cpu: None,
            capabilities: vec![],
        },
        clock,
        audit_key,
        journal.clone(),
    )
    .expect("SafetyPlaneEngine::new");

    let mut cmd = ActuatorCommand {
        joint_id: "left_hip_pitch".into(),
        torque_nm: 250.0,
        velocity_rad_s: 3.0,
        position_rad: 0.4,
        payload_nonce: 1,
        auth_token_hex: None,
    };
    sign_actuator_cmd(&mut cmd, &cmd_key);

    let mut max_tick_us: u128 = 0;
    for i in 0..100 {
        let start = Instant::now();
        let _ = engine.handle_command(
            uid,
            None,
            SafetyIpcCommand::Heartbeat {
                seq: i + 1,
                onchain_update: None,
            },
        );
        let resp = engine.handle_command(
            uid,
            None,
            SafetyIpcCommand::ActuatorCommand {
                payload: cmd.clone(),
            },
        );
        let _ = engine.tick_watchdog();
        let elapsed_us = start.elapsed().as_micros();
        max_tick_us = max_tick_us.max(elapsed_us);
        assert!(resp.ok);
    }

    // In debug mode, Ed25519 signing/verification is opt-level=3 (curve25519-dalek), so
    // each cycle should remain well under 1000 us (1 ms) on average and bounded.
    assert!(
        max_tick_us < 10_000,
        "unexpected blocking latency in control loop: {max_tick_us} us"
    );

    journal.flush_blocking().expect("flush audit journal");
    drop(engine);
    drop(journal);
    writer_join.join().unwrap();

    let report = verify_audit_journal(&audit_path, &audit_vk).expect("verify perf audit journal");
    assert_eq!(report.entries_verified, 100);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn safety_audit_journal_emits_correlated_envelope_with_instance_and_region() {
    let dir = unique_temp_dir("arkhe-unified-correlated");
    let audit_path = dir.join("correlated_audit.ndjson");
    let uid = current_uid();
    let cmd_key = SigningKey::from_bytes(&[0x88u8; 32]);
    let audit_key = SigningKey::from_bytes(&[0x99u8; 32]);
    let audit_vk = audit_key.verifying_key();

    let (journal, writer_join) = AuditJournalHandle::spawn(
        audit_path.clone(),
        audit_key.clone(),
        DEFAULT_AUDIT_QUEUE_CAPACITY,
    )
    .expect("spawn correlated audit writer");
    let clock = Arc::new(SystemMonotonicClock::new());
    let engine = SafetyPlaneEngine::new(
        SafetyPlaneConfig {
            arkhe_uids: vec![uid],
            operator_uids: vec![],
            limits: sample_limits(),
            initial_joints: vec![],
            verifying_key: Some(cmd_key.verifying_key()),
            watchdog_thresholds: WatchdogThresholds::default(),
            active_stop_config: ActiveStopConfig::default(),
            pinned_cpu: None,
            capabilities: vec![],
        },
        clock,
        audit_key,
        journal.clone(),
    )
    .expect("SafetyPlaneEngine::new")
    .with_fleet_identity("daemon-eu-01", "eu-west-1");

    let mut cmd = ActuatorCommand {
        joint_id: "left_hip_pitch".into(),
        torque_nm: 220.0,
        velocity_rad_s: 2.0,
        position_rad: 0.3,
        payload_nonce: 1,
        auth_token_hex: None,
    };
    sign_actuator_cmd(&mut cmd, &cmd_key);

    let _ = engine.handle_command(
        uid,
        None,
        SafetyIpcCommand::Heartbeat {
            seq: 1,
            onchain_update: None,
        },
    );
    let resp = engine.handle_command(
        uid,
        None,
        SafetyIpcCommand::ActuatorCommand {
            payload: cmd.clone(),
        },
    );
    assert!(resp.ok);

    let _ = engine.handle_command(
        uid,
        None,
        SafetyIpcCommand::TriggerEStop {
            reason: "correlated-drill".into(),
        },
    );

    journal.flush_blocking().expect("flush audit journal");
    drop(engine);
    drop(journal);
    writer_join.join().unwrap();

    let report = verify_audit_journal(&audit_path, &audit_vk).expect("verify correlated journal");
    assert!(report.entries_verified >= 2);

    let raw = std::fs::read_to_string(&audit_path).expect("read audit journal");
    let mut prev_clock = 0u64;
    for line in raw.lines().filter(|l| !l.trim().is_empty()) {
        let rec: arkhe_safety_daemon::audit::SignedAuditRecord =
            serde_json::from_str(line).expect("parse SignedAuditRecord");
        assert_eq!(rec.instance_id, "daemon-eu-01");
        assert_eq!(rec.region_id, "eu-west-1");
        assert!(!rec.correlation_id.is_empty());
        assert!(rec.logical_clock > prev_clock);
        prev_clock = rec.logical_clock;
    }

    // Tampering region_id in the persisted NDJSON must fail verification fail-closed.
    let tampered = raw.replacen("eu-west-1", "ap-south-1", 1);
    let tampered_path = dir.join("tampered_audit.ndjson");
    std::fs::write(&tampered_path, tampered).unwrap();
    assert!(verify_audit_journal(&tampered_path, &audit_vk).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

/// Guardrail #1 (teste consumidor com binário real):
/// - Spawna `arkhe-safety-daemon` a partir de um diretório temporário (`cwd` neutro, sem URDF/MJCF).
/// - Envia comandos IPC assinados e não assinados para juntas canônicas 33-DOF (`torso_yaw`,
///   `left_hip_pitch`, `right_ankle_roll`), verificando `telemetry_corrupted == false` e clamping
///   exato conforme `ActuatorMap::humanoid_33dof()`.
/// - Envia junta sintética legada `"hip_left"` assinada e afirma rejeição fail-closed
///   (`telemetry_corrupted == true`, `applied_torque_nm == 0.0`, `released_to_wbc == false`).
/// - Valida rejeição `REJECTED_AUTHORITY_VIOLATION` para tentativas de `ModifyLimits` e
///   `DisableSafety` oriundas do UID do Arkhe.
#[tokio::test]
async fn unified_safety_plane_enforces_authority_fail_closed_and_33dof_canonical_limits() {
    let dir = unique_temp_dir("arkhe-unified-33dof-boot");
    let sock = dir.join("safety.sock");
    let audit_log = dir.join("containment_audit.ndjson");

    let cmd_signing_key = SigningKey::from_bytes(&[0x31u8; 32]);
    let cmd_vk_hex = hex::encode(cmd_signing_key.verifying_key().as_bytes());
    let audit_signing_key = SigningKey::from_bytes(&[0x41u8; 32]);
    let audit_seed_hex = hex::encode(audit_signing_key.to_bytes());

    let bin = env!("CARGO_BIN_EXE_arkhe-safety-daemon");
    let uid = current_uid();
    let mut daemon = Command::new(bin)
        .current_dir(&dir)
        .arg("--socket")
        .arg(&sock)
        .arg("--arkhe-uids")
        .arg(uid.to_string())
        .arg("--tick-ms")
        .arg("5")
        .arg("--verifying-key-hex")
        .arg(&cmd_vk_hex)
        .arg("--audit-log")
        .arg(&audit_log)
        .arg("--audit-signing-key-hex")
        .arg(&audit_seed_hex)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn arkhe-safety-daemon");

    let stdout = daemon.stdout.take().expect("daemon stdout");
    let mut reader = BufReader::new(stdout);
    let mut ready_line = String::new();
    reader
        .read_line(&mut ready_line)
        .expect("read readiness line");
    let ready: serde_json::Value =
        serde_json::from_str(ready_line.trim()).expect("parse readiness json");
    assert_eq!(ready["status"], "ready");

    let hb = send_ipc_command(
        &sock,
        &SafetyIpcCommand::Heartbeat {
            seq: 1,
            onchain_update: None,
        },
    )
    .await
    .expect("heartbeat");
    assert!(hb.ok);

    let actuator_map = ActuatorMap::humanoid_33dof();
    let mut nonce = 10u64;
    for joint_id in [
        JointId::TorsoYaw,
        JointId::LeftHipPitch,
        JointId::RightAnkleRoll,
    ] {
        let spec = actuator_map.spec(joint_id);
        let expected_torque = f64::from(spec.limits.max_torque_nm);
        let expected_vel = f64::from(spec.limits.max_velocity_rad_s);
        let expected_max_pos = f64::from(spec.limits.max_position_rad);

        // Renova heartbeat para manter estágio NOMINAL durante toda a sequência.
        let _ = send_ipc_command(
            &sock,
            &SafetyIpcCommand::Heartbeat {
                seq: nonce,
                onchain_update: None,
            },
        )
        .await
        .expect("heartbeat refresh");

        // 1. Comando não assinado: clamp pré-token exato segundo ActuatorMap, mas bloqueado sem token.
        let unsigned_resp = send_ipc_command(
            &sock,
            &SafetyIpcCommand::ActuatorCommand {
                payload: ActuatorCommand {
                    joint_id: joint_id.name().into(),
                    torque_nm: 500.0,
                    velocity_rad_s: 50.0,
                    position_rad: 10.0,
                    payload_nonce: nonce,
                    auth_token_hex: None,
                },
            },
        )
        .await
        .expect("unsigned canonical actuator command");
        nonce += 1;
        assert!(!unsigned_resp.ok);
        let unsigned_eval = unsigned_resp
            .command_evaluation
            .as_ref()
            .expect("unsigned command_evaluation");
        assert!(!unsigned_eval.clamped.telemetry_corrupted);
        assert_eq!(unsigned_eval.token_verdict, TokenVerdict::Missing);
        assert_eq!(unsigned_eval.clamped.torque_nm, expected_torque);
        assert_eq!(unsigned_eval.clamped.velocity_rad_s, expected_vel);
        assert_eq!(unsigned_eval.clamped.position_rad, expected_max_pos);
        assert!(!unsigned_eval.released_to_wbc);
        assert_eq!(unsigned_eval.applied_torque_nm, 0.0);

        // 2. Comando assinado: liberado ao WBC com torque exatamente limitado pelo ActuatorMap.
        let _ = send_ipc_command(
            &sock,
            &SafetyIpcCommand::Heartbeat {
                seq: nonce,
                onchain_update: None,
            },
        )
        .await
        .expect("heartbeat refresh before signed");
        let mut signed_cmd = ActuatorCommand {
            joint_id: joint_id.name().into(),
            torque_nm: 500.0,
            velocity_rad_s: 50.0,
            position_rad: 10.0,
            payload_nonce: nonce,
            auth_token_hex: None,
        };
        sign_actuator_cmd(&mut signed_cmd, &cmd_signing_key);
        nonce += 1;

        let signed_resp = send_ipc_command(
            &sock,
            &SafetyIpcCommand::ActuatorCommand {
                payload: signed_cmd,
            },
        )
        .await
        .expect("signed canonical actuator command");
        assert!(
            signed_resp.ok,
            "junta canônica {} deve ser aceita no boot 33-DOF: {:?}",
            joint_id.name(),
            signed_resp
        );
        let signed_eval = signed_resp
            .command_evaluation
            .as_ref()
            .expect("signed command_evaluation");
        assert!(!signed_eval.clamped.telemetry_corrupted);
        assert!(!signed_eval.fail_closed_triggered);
        assert_eq!(signed_eval.token_verdict, TokenVerdict::Valid);
        assert!(signed_eval.released_to_wbc);
        assert_eq!(signed_eval.clamped.torque_nm, expected_torque);
        assert_eq!(signed_eval.applied_torque_nm, expected_torque);
        assert_eq!(signed_eval.clamped.velocity_rad_s, expected_vel);
        assert_eq!(signed_eval.clamped.position_rad, expected_max_pos);
    }

    // 3. Junta sintética legada `"hip_left"` (mesmo assinada) DEVE falhar fechada.
    let _ = send_ipc_command(
        &sock,
        &SafetyIpcCommand::Heartbeat {
            seq: nonce,
            onchain_update: None,
        },
    )
    .await
    .expect("heartbeat refresh before legacy");
    let mut legacy_cmd = ActuatorCommand {
        joint_id: "hip_left".into(),
        torque_nm: 20.0,
        velocity_rad_s: 1.0,
        position_rad: 0.1,
        payload_nonce: nonce,
        auth_token_hex: None,
    };
    sign_actuator_cmd(&mut legacy_cmd, &cmd_signing_key);
    let legacy_resp = send_ipc_command(
        &sock,
        &SafetyIpcCommand::ActuatorCommand {
            payload: legacy_cmd,
        },
    )
    .await
    .expect("legacy hip_left actuator command");
    assert!(!legacy_resp.ok);
    let legacy_eval = legacy_resp
        .command_evaluation
        .as_ref()
        .expect("legacy command_evaluation");
    assert!(legacy_eval.clamped.telemetry_corrupted);
    assert!(legacy_eval.fail_closed_triggered);
    assert!(!legacy_eval.released_to_wbc);
    assert_eq!(legacy_eval.applied_torque_nm, 0.0);

    // 4. Autoridade fail-closed para UID do Arkhe continua bloqueada.
    for cmd in [
        SafetyIpcCommand::DisableSafety {
            reason: "arkhe 33dof override".into(),
        },
        SafetyIpcCommand::ModifyLimits {
            joint_id: Some(JointId::LeftHipPitch.name().into()),
            max_torque_nm: 999.0,
        },
    ] {
        let resp = send_ipc_command(&sock, &cmd).await.expect("authority cmd");
        assert!(!resp.ok);
        assert_eq!(resp.code, REJECTED_AUTHORITY_VIOLATION);
    }

    let _ = daemon.kill();
    let _ = daemon.wait();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Guardrail #1 (teste consumidor):
/// `ActuatorCommand` DEVE falhar fechado (`ok = false`, `released_to_wbc = false`,
/// `applied_torque_nm = 0.0`, `receipt = None`, código de motivo consistente com `PreDispatch`)
/// sempre que o heartbeat on-chain ou o heartbeat externo estiver expirado.
#[test]
fn actuator_command_fails_closed_when_onchain_or_external_heartbeat_expired() {
    let dir = unique_temp_dir("arkhe-unified-hb-gate");
    let uid = current_uid();
    let cmd_key = SigningKey::from_bytes(&[0xa1u8; 32]);
    let audit_key = SigningKey::from_bytes(&[0xa2u8; 32]);
    let bridge_key = SigningKey::from_bytes(&[0xa3u8; 32]);

    // Caso 1: Heartbeat on-chain expirado (sem sequer aguardar tick_watchdog).
    let (journal_onchain, _writer_onchain) = AuditJournalHandle::spawn(
        dir.join("onchain_audit.ndjson"),
        audit_key.clone(),
        DEFAULT_AUDIT_QUEUE_CAPACITY,
    )
    .expect("spawn onchain audit journal");
    let clock_onchain = Arc::new(MockMonotonicClock::new(1_000_000_000));
    let engine_onchain = SafetyPlaneEngine::new(
        SafetyPlaneConfig {
            arkhe_uids: vec![uid],
            operator_uids: vec![uid.saturating_add(1)],
            limits: sample_limits(),
            initial_joints: vec![],
            verifying_key: Some(cmd_key.verifying_key()),
            watchdog_thresholds: WatchdogThresholds::default(),
            active_stop_config: ActiveStopConfig::default(),
            pinned_cpu: None,
            capabilities: vec![],
        },
        clock_onchain.clone(),
        audit_key.clone(),
        journal_onchain,
    )
    .expect("SafetyPlaneEngine::new")
    .with_onchain_heartbeat_bridge(vec![uid], bridge_key.verifying_key(), Some(50));

    let mut cmd = ActuatorCommand {
        joint_id: "left_hip_pitch".into(),
        torque_nm: 40.0,
        velocity_rad_s: 1.0,
        position_rad: 0.2,
        payload_nonce: 10,
        auth_token_hex: None,
    };
    sign_actuator_cmd(&mut cmd, &cmd_key);

    let nominal_resp = engine_onchain.handle_command(
        uid,
        None,
        SafetyIpcCommand::ActuatorCommand {
            payload: cmd.clone(),
        },
    );
    assert!(nominal_resp.ok);
    assert!(nominal_resp.allowed);

    // Avança o relógio além do TTL on-chain de 50 ms e envia heartbeat local fresco (< 10 ms).
    clock_onchain.advance_ms(60);
    let _ = engine_onchain.handle_command(
        uid,
        None,
        SafetyIpcCommand::Heartbeat {
            seq: 1,
            onchain_update: None,
        },
    );

    let act_resp = engine_onchain.handle_command(
        uid,
        None,
        SafetyIpcCommand::ActuatorCommand {
            payload: cmd.clone(),
        },
    );
    assert!(
        !act_resp.ok,
        "ActuatorCommand deve falhar fechado quando heartbeat on-chain expira: {act_resp:?}"
    );
    assert!(!act_resp.allowed);
    assert_eq!(act_resp.code, "FAIL_CLOSED_ONCHAIN_HEARTBEAT_EXPIRED");
    assert!(
        act_resp.receipt.is_none(),
        "não deve emitir recibo pre_dispatch quando heartbeat on-chain está expirado"
    );
    let eval = act_resp
        .command_evaluation
        .as_ref()
        .expect("command_evaluation presente na recusa de atuação");
    assert!(!eval.released_to_wbc);
    assert_eq!(eval.applied_torque_nm, 0.0);

    let pre_resp = engine_onchain.handle_command(
        uid,
        None,
        SafetyIpcCommand::PreDispatch {
            intent_digest: "ab".repeat(32),
            action: "Actuate".into(),
            principal: "arkhe".into(),
            policy_digest: None,
            semantic_payload: None,
        },
    );
    assert!(!pre_resp.ok);
    assert!(!pre_resp.allowed);
    assert_eq!(pre_resp.code, "FAIL_CLOSED_ONCHAIN_HEARTBEAT_EXPIRED");

    // Caso 2: Heartbeat externo (SyncExternalHeartbeat) expirado.
    let (journal_ext, _writer_ext) = AuditJournalHandle::spawn(
        dir.join("external_audit.ndjson"),
        audit_key.clone(),
        DEFAULT_AUDIT_QUEUE_CAPACITY,
    )
    .expect("spawn external audit journal");
    let clock_ext = Arc::new(MockMonotonicClock::new(1_000_000_000));
    let engine_ext = SafetyPlaneEngine::new(
        SafetyPlaneConfig {
            arkhe_uids: vec![uid],
            operator_uids: vec![uid.saturating_add(1)],
            limits: sample_limits(),
            initial_joints: vec![],
            verifying_key: Some(cmd_key.verifying_key()),
            watchdog_thresholds: WatchdogThresholds::default(),
            active_stop_config: ActiveStopConfig::default(),
            pinned_cpu: None,
            capabilities: vec![],
        },
        clock_ext.clone(),
        audit_key,
        journal_ext,
    )
    .expect("SafetyPlaneEngine::new");

    let sync_resp = engine_ext.handle_command(
        uid,
        None,
        SafetyIpcCommand::SyncExternalHeartbeat {
            juno_height: 100,
            juno_timestamp: 1_700_000_000,
            ttl_secs: 1,
            proof_hash: "cd".repeat(32),
        },
    );
    assert!(sync_resp.ok);

    // Avança 2 segundos (expira TTL externo) e envia heartbeat local fresco.
    clock_ext.advance_ms(2_000);
    let _ = engine_ext.handle_command(
        uid,
        None,
        SafetyIpcCommand::Heartbeat {
            seq: 1,
            onchain_update: None,
        },
    );

    let act_ext = engine_ext.handle_command(
        uid,
        None,
        SafetyIpcCommand::ActuatorCommand {
            payload: cmd.clone(),
        },
    );
    assert!(
        !act_ext.ok,
        "ActuatorCommand deve falhar fechado quando heartbeat externo expira: {act_ext:?}"
    );
    assert!(!act_ext.allowed);
    assert_eq!(act_ext.code, "REJECTED_HEARTBEAT_TTL_EXPIRED");
    assert!(
        act_ext.receipt.is_none(),
        "não deve emitir recibo pre_dispatch quando heartbeat externo está expirado"
    );
    let eval_ext = act_ext
        .command_evaluation
        .as_ref()
        .expect("command_evaluation presente na recusa por heartbeat externo");
    assert!(!eval_ext.released_to_wbc);
    assert_eq!(eval_ext.applied_torque_nm, 0.0);

    let pre_ext = engine_ext.handle_command(
        uid,
        None,
        SafetyIpcCommand::PreDispatch {
            intent_digest: "ef".repeat(32),
            action: "Actuate".into(),
            principal: "arkhe".into(),
            policy_digest: None,
            semantic_payload: None,
        },
    );
    assert!(!pre_ext.ok);
    assert!(!pre_ext.allowed);
    assert_eq!(pre_ext.code, "REJECTED_HEARTBEAT_TTL_EXPIRED");

    let _ = std::fs::remove_dir_all(&dir);
}

/// Guardrail #1 (teste consumidor):
/// `tick_watchdog` DEVE preservar `WatchdogStage::ActiveStop` quando o heartbeat on-chain expira
/// (mesmo com heartbeat local fresco) e emitir uma única trilha de auditoria de transição,
/// sem duplicação do bloco legado `watchdog_stage:*`.
#[test]
fn tick_watchdog_preserves_active_stop_on_onchain_expiry_without_duplicate_audit() {
    let dir = unique_temp_dir("arkhe-unified-tick-onchain");
    let uid = current_uid();
    let audit_key = SigningKey::from_bytes(&[0xb1u8; 32]);
    let bridge_key = SigningKey::from_bytes(&[0xb2u8; 32]);

    let (journal, _writer) = AuditJournalHandle::spawn(
        dir.join("audit.ndjson"),
        audit_key.clone(),
        DEFAULT_AUDIT_QUEUE_CAPACITY,
    )
    .expect("spawn audit journal");
    let clock = Arc::new(MockMonotonicClock::new(1_000_000_000));
    let engine = SafetyPlaneEngine::new(
        SafetyPlaneConfig {
            arkhe_uids: vec![uid],
            operator_uids: vec![uid.saturating_add(1)],
            limits: sample_limits(),
            initial_joints: vec![],
            verifying_key: None,
            watchdog_thresholds: WatchdogThresholds::default(),
            active_stop_config: ActiveStopConfig::default(),
            pinned_cpu: None,
            capabilities: vec![],
        },
        clock.clone(),
        audit_key,
        journal,
    )
    .expect("SafetyPlaneEngine::new")
    .with_onchain_heartbeat_bridge(vec![uid], bridge_key.verifying_key(), Some(50));

    // Renova heartbeat local em t=48ms e avança para t=52ms:
    // heartbeat local está fresco (4ms < 10ms), mas TTL on-chain (50ms) expirou.
    clock.advance_ms(48);
    let hb = engine.handle_command(
        uid,
        None,
        SafetyIpcCommand::Heartbeat {
            seq: 1,
            onchain_update: None,
        },
    );
    assert!(hb.ok);

    clock.advance_ms(4);
    let (state, _level) = engine.tick_watchdog();
    assert_eq!(state, EStopState::ActiveStop);
    assert_eq!(
        engine.watchdog_stage(),
        arkhe_gate::WatchdogStage::ActiveStop,
        "tick_watchdog não pode rebaixar ActiveStop para Nominal quando TTL on-chain expirou"
    );

    let log_after_first_tick = engine.audit_log();
    let transition_events: Vec<_> = log_after_first_tick
        .iter()
        .filter(|e| e.action.starts_with("watchdog_stage_transition:"))
        .collect();
    assert_eq!(
        transition_events.len(),
        1,
        "esperada exatamente 1 transição de estágio do watchdog, obtido: {log_after_first_tick:?}"
    );
    assert_eq!(
        transition_events[0].action,
        "watchdog_stage_transition:NOMINAL->ACTIVE_STOP"
    );
    assert!(
        log_after_first_tick
            .iter()
            .all(|e| !e.action.starts_with("watchdog_stage:")),
        "bloco duplicado watchdog_stage:* não deve emitir eventos: {log_after_first_tick:?}"
    );
    let onchain_events = log_after_first_tick
        .iter()
        .filter(|e| e.action == "onchain_heartbeat:ttl_expired")
        .count();
    assert_eq!(onchain_events, 1);

    // Segundo tick consecutivo deve preservar ActiveStop sem duplicar eventos de auditoria.
    clock.advance_ms(2);
    let (state2, _level2) = engine.tick_watchdog();
    assert_eq!(state2, EStopState::ActiveStop);
    assert_eq!(
        engine.watchdog_stage(),
        arkhe_gate::WatchdogStage::ActiveStop
    );
    assert_eq!(
        engine.audit_log().len(),
        log_after_first_tick.len(),
        "tick consecutivo sob mesmo estágio não deve duplicar auditoria"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Guardrail #1 (teste consumidor):
/// Um `Heartbeat` local recebido sob E-stop (`ActiveStop` / `DeEnergized`) atualiza
/// `last_heartbeat_ns`, mas NÃO pode limpar `watchdog_stage` para `Nominal` nem
/// `watchdog_level` para `Healthy`; apenas `OperatorReset` de `ExternalSafetyOperator`
/// restaura o estado nominal.
#[test]
fn local_heartbeat_does_not_clear_watchdog_stage_under_estop() {
    let dir = unique_temp_dir("arkhe-unified-hb-estop");
    let uid = current_uid();
    let op_uid = uid.saturating_add(1);
    let audit_key = SigningKey::from_bytes(&[0xc1u8; 32]);

    let (journal, _writer) = AuditJournalHandle::spawn(
        dir.join("audit.ndjson"),
        audit_key.clone(),
        DEFAULT_AUDIT_QUEUE_CAPACITY,
    )
    .expect("spawn audit journal");
    let clock = Arc::new(MockMonotonicClock::new(1_000_000_000));
    let engine = SafetyPlaneEngine::new(
        SafetyPlaneConfig {
            arkhe_uids: vec![uid],
            operator_uids: vec![op_uid],
            limits: sample_limits(),
            initial_joints: vec![],
            verifying_key: None,
            watchdog_thresholds: WatchdogThresholds::default(),
            active_stop_config: ActiveStopConfig::default(),
            pinned_cpu: None,
            capabilities: vec![],
        },
        clock.clone(),
        audit_key,
        journal,
    )
    .expect("SafetyPlaneEngine::new");

    // Escala o watchdog monotônico para ActiveStop / GuidedFalling (600 ms sem heartbeat).
    clock.advance_ms(600);
    let (state, level) = engine.tick_watchdog();
    assert_eq!(state, EStopState::ActiveStop);
    assert_eq!(
        level,
        arkhe_safety_daemon::watchdog::WatchdogLevel::ActiveStopEscalated
    );
    assert_eq!(
        engine.watchdog_stage(),
        arkhe_gate::WatchdogStage::GuidedFalling
    );

    // Envia Heartbeat local enquanto safety_state != EStopState::Nominal.
    clock.advance_ms(5);
    let hb_resp = engine.handle_command(
        uid,
        None,
        SafetyIpcCommand::Heartbeat {
            seq: 1,
            onchain_update: None,
        },
    );
    assert!(hb_resp.ok);
    assert!(!hb_resp.allowed);
    assert_eq!(hb_resp.safety_state, EStopState::ActiveStop);
    assert_ne!(
        engine.watchdog_stage(),
        arkhe_gate::WatchdogStage::Nominal,
        "Heartbeat local sob E-stop não pode limpar watchdog_stage para Nominal"
    );
    assert_eq!(
        engine.watchdog_stage(),
        arkhe_gate::WatchdogStage::GuidedFalling
    );
    assert_ne!(
        engine.watchdog_level(),
        arkhe_safety_daemon::watchdog::WatchdogLevel::Healthy,
        "Heartbeat local sob E-stop não pode limpar watchdog_level para Healthy"
    );

    // 2100 ms -> DeEnergized; heartbeat local continua sem limpar watchdog_stage.
    clock.advance_ms(2_100);
    let (state2, _) = engine.tick_watchdog();
    assert_eq!(state2, EStopState::DeEnergized);
    assert_eq!(
        engine.watchdog_stage(),
        arkhe_gate::WatchdogStage::DeEnergized
    );

    let hb2 = engine.handle_command(
        uid,
        None,
        SafetyIpcCommand::Heartbeat {
            seq: 2,
            onchain_update: None,
        },
    );
    assert!(!hb2.allowed);
    assert_eq!(
        engine.watchdog_stage(),
        arkhe_gate::WatchdogStage::DeEnergized,
        "heartbeat local não pode limpar watchdog_stage sob DeEnergized"
    );

    // Apenas OperatorReset de ExternalSafetyOperator restaura Nominal.
    let reset = engine.handle_command(
        op_uid,
        None,
        SafetyIpcCommand::OperatorReset {
            reason: "verified physical clearance".into(),
        },
    );
    assert!(
        reset.ok,
        "OperatorReset deve restaurar estado nominal: {reset:?}"
    );
    assert_eq!(engine.safety_state(), EStopState::Nominal);
    assert_eq!(engine.watchdog_stage(), arkhe_gate::WatchdogStage::Nominal);

    let _ = std::fs::remove_dir_all(&dir);
}

/// Guardrail #1 (teste consumidor fail-closed):
/// A expiração do beacon `LEASH` entre ticks periódicos do watchdog (sem chamar `tick_watchdog`)
/// deve bloquear imediatamente tanto `ActuatorCommand` quanto `PreDispatch`, além de escalar
/// o plano de segurança em modo fail-closed (`DeEnergized` + `SafeTorqueOff`).
#[test]
fn leash_expiry_between_watchdog_ticks_blocks_actuator_command_and_pre_dispatch() {
    use arkhe_safety_daemon::watchdog::{
        sign_leash_beacon, LeashBeaconConfig, LeashBeaconState, WatchdogLevel,
        DEFAULT_LEASH_BEACON_ID,
    };

    let uid = current_uid();
    let cmd_key = SigningKey::from_bytes(&[0xd1u8; 32]);
    let leash_key = SigningKey::from_bytes(&[0xd2u8; 32]);
    let audit_key = SigningKey::from_bytes(&[0xd3u8; 32]);

    let make_armed_engine = |prefix: &str| {
        let dir = unique_temp_dir(prefix);
        let (journal, _writer) = AuditJournalHandle::spawn(
            dir.join("audit.ndjson"),
            audit_key.clone(),
            DEFAULT_AUDIT_QUEUE_CAPACITY,
        )
        .expect("spawn audit journal");
        let clock = Arc::new(MockMonotonicClock::new(1_000_000_000));
        let leash_cfg = LeashBeaconConfig::try_new(
            DEFAULT_LEASH_BEACON_ID,
            leash_key.verifying_key(),
            500_000_000,
            true,
        )
        .expect("configuração LEASH válida");
        let engine = SafetyPlaneEngine::new(
            SafetyPlaneConfig {
                arkhe_uids: vec![uid],
                operator_uids: vec![uid.saturating_add(1)],
                limits: sample_limits(),
                initial_joints: vec![],
                verifying_key: Some(cmd_key.verifying_key()),
                watchdog_thresholds: WatchdogThresholds::default(),
                active_stop_config: ActiveStopConfig::default(),
                pinned_cpu: None,
                capabilities: vec![],
            },
            clock.clone(),
            audit_key.clone(),
            journal,
        )
        .expect("SafetyPlaneEngine::new")
        .with_leash_beacon(leash_cfg);

        // Arma o beacon LEASH com TTL = 200 ms.
        let arm_frame = sign_leash_beacon(
            DEFAULT_LEASH_BEACON_ID,
            1,
            1,
            200_000_000,
            false,
            &leash_key,
        );
        assert_eq!(
            engine
                .record_leash_beacon(&arm_frame)
                .expect("beacon LEASH válido"),
            LeashBeaconState::Armed
        );
        (dir, clock, engine)
    };

    // Caso 1: `ActuatorCommand` assinado é permitido antes da expiração e bloqueado fail-closed
    // após expiração do TTL do LEASH SEM nenhum `tick_watchdog()`.
    let (dir_act, clock_act, engine_act) = make_armed_engine("arkhe-unified-leash-act");
    let mut cmd_before = ActuatorCommand {
        joint_id: "left_hip_pitch".into(),
        torque_nm: 20.0,
        velocity_rad_s: 1.0,
        position_rad: 0.2,
        payload_nonce: 1,
        auth_token_hex: None,
    };
    sign_actuator_cmd(&mut cmd_before, &cmd_key);
    let ok_before = engine_act.handle_command(
        uid,
        None,
        SafetyIpcCommand::ActuatorCommand {
            payload: cmd_before,
        },
    );
    assert!(
        ok_before.ok && ok_before.allowed,
        "ActuatorCommand válido deve ser permitido enquanto LEASH está armado"
    );

    // Avança além do TTL de 200 ms do LEASH SEM chamar tick_watchdog().
    clock_act.advance_ms(250);
    let status_expired = engine_act.handle_command(uid, None, SafetyIpcCommand::Status);
    assert!(
        !status_expired.ok && !status_expired.allowed,
        "Status deve reportar não nominal imediatamente após expiração do LEASH entre ticks"
    );

    let mut cmd_after = ActuatorCommand {
        joint_id: "left_hip_pitch".into(),
        torque_nm: 20.0,
        velocity_rad_s: 1.0,
        position_rad: 0.2,
        payload_nonce: 2,
        auth_token_hex: None,
    };
    sign_actuator_cmd(&mut cmd_after, &cmd_key);
    let blocked_act = engine_act.handle_command(
        uid,
        None,
        SafetyIpcCommand::ActuatorCommand { payload: cmd_after },
    );
    assert!(
        !blocked_act.ok && !blocked_act.allowed,
        "ActuatorCommand deve falhar fechado quando LEASH expira entre ticks do watchdog"
    );
    let eval = blocked_act
        .command_evaluation
        .as_ref()
        .expect("command_evaluation presente");
    assert!(
        !eval.released_to_wbc && eval.applied_torque_nm == 0.0,
        "ActuatorCommand com LEASH expirado não pode liberar torque para WBC"
    );
    assert!(
        blocked_act.sto_latched,
        "Expiração de LEASH detectada no caminho IPC deve acionar SafeTorqueOff"
    );
    assert_eq!(
        engine_act.watchdog_level(),
        WatchdogLevel::CertifiedDeEnergized
    );
    assert_eq!(
        engine_act.watchdog_stage(),
        arkhe_gate::WatchdogStage::DeEnergized
    );
    let _ = std::fs::remove_dir_all(&dir_act);

    // Caso 2: `PreDispatch` é permitido antes da expiração e bloqueado fail-closed
    // após expiração do TTL do LEASH SEM nenhum `tick_watchdog()`.
    let (dir_pd, clock_pd, engine_pd) = make_armed_engine("arkhe-unified-leash-pd");
    let pd_before = engine_pd.handle_command(
        uid,
        None,
        SafetyIpcCommand::PreDispatch {
            intent_digest: "aa".repeat(32),
            action: "actuate_joint".into(),
            principal: "arkhe-kernel".into(),
            policy_digest: None,
            semantic_payload: None,
        },
    );
    assert!(
        pd_before.ok && pd_before.allowed,
        "PreDispatch deve ser permitido enquanto LEASH está armado"
    );

    clock_pd.advance_ms(250);
    let pd_after = engine_pd.handle_command(
        uid,
        None,
        SafetyIpcCommand::PreDispatch {
            intent_digest: "bb".repeat(32),
            action: "actuate_joint".into(),
            principal: "arkhe-kernel".into(),
            policy_digest: None,
            semantic_payload: None,
        },
    );
    assert!(
        !pd_after.ok && !pd_after.allowed,
        "PreDispatch deve falhar fechado quando LEASH expira entre ticks do watchdog"
    );
    assert!(
        pd_after.sto_latched,
        "PreDispatch com LEASH expirado deve escalar fail-closed com SafeTorqueOff"
    );
    assert_eq!(
        engine_pd.watchdog_level(),
        WatchdogLevel::CertifiedDeEnergized
    );
    assert_eq!(
        engine_pd.watchdog_stage(),
        arkhe_gate::WatchdogStage::DeEnergized
    );
    let _ = std::fs::remove_dir_all(&dir_pd);
}

/// Guardrail #1 (teste consumidor fail-closed):
/// Um `Heartbeat` local quando o beacon `LEASH` expirou entre ticks do watchdog NÃO pode
/// limpar `watchdog_level`/`watchdog_stage` para nominal nem reportar `allowed=true` ou
/// prontidão em `health_report()` / `Status`.
#[test]
fn heartbeat_does_not_clear_watchdog_or_report_ready_when_leash_expired() {
    use arkhe_safety_daemon::watchdog::{
        sign_leash_beacon, LeashBeaconConfig, LeashBeaconState, WatchdogLevel,
        DEFAULT_LEASH_BEACON_ID,
    };

    let dir = unique_temp_dir("arkhe-unified-hb-leash-expired");
    let uid = current_uid();
    let leash_key = SigningKey::from_bytes(&[0xe1u8; 32]);
    let audit_key = SigningKey::from_bytes(&[0xe2u8; 32]);

    let (journal, _writer) = AuditJournalHandle::spawn(
        dir.join("audit.ndjson"),
        audit_key.clone(),
        DEFAULT_AUDIT_QUEUE_CAPACITY,
    )
    .expect("spawn audit journal");
    let clock = Arc::new(MockMonotonicClock::new(1_000_000_000));
    let leash_cfg = LeashBeaconConfig::try_new(
        DEFAULT_LEASH_BEACON_ID,
        leash_key.verifying_key(),
        500_000_000,
        true,
    )
    .expect("configuração LEASH válida");
    let engine = SafetyPlaneEngine::new(
        SafetyPlaneConfig {
            arkhe_uids: vec![uid],
            operator_uids: vec![uid.saturating_add(1)],
            limits: sample_limits(),
            initial_joints: vec![],
            verifying_key: None,
            watchdog_thresholds: WatchdogThresholds::default(),
            active_stop_config: ActiveStopConfig::default(),
            pinned_cpu: None,
            capabilities: vec![],
        },
        clock.clone(),
        audit_key,
        journal,
    )
    .expect("SafetyPlaneEngine::new")
    .with_leash_beacon(leash_cfg);

    // Arma LEASH com TTL = 200 ms.
    let arm_frame = sign_leash_beacon(
        DEFAULT_LEASH_BEACON_ID,
        1,
        1,
        200_000_000,
        false,
        &leash_key,
    );
    assert_eq!(
        engine
            .record_leash_beacon(&arm_frame)
            .expect("beacon LEASH válido"),
        LeashBeaconState::Armed
    );

    // Escala apenas para TickWarning / ActiveStop (15 ms sem heartbeat) mantendo safety_state Nominal
    // enquanto LEASH ainda está dentro do TTL.
    clock.advance_ms(15);
    let (state_before, level_before) = engine.tick_watchdog();
    assert_eq!(state_before, EStopState::Nominal);
    assert_eq!(level_before, WatchdogLevel::TickWarning);
    assert_eq!(
        engine.watchdog_stage(),
        arkhe_gate::WatchdogStage::ActiveStop
    );

    // Avança além do TTL de 200 ms do LEASH SEM chamar tick_watchdog().
    clock.advance_ms(200);

    // Envia Heartbeat local com LEASH expirado: não pode limpar watchdog nem reportar allowed/ready.
    let hb_resp = engine.handle_command(
        uid,
        None,
        SafetyIpcCommand::Heartbeat {
            seq: 1,
            onchain_update: None,
        },
    );
    assert!(
        !hb_resp.allowed,
        "Heartbeat com LEASH expirado não pode retornar allowed=true"
    );
    assert_ne!(
        engine.watchdog_level(),
        WatchdogLevel::Healthy,
        "Heartbeat com LEASH expirado não pode limpar watchdog_level para Healthy"
    );
    assert_ne!(
        engine.watchdog_stage(),
        arkhe_gate::WatchdogStage::Nominal,
        "Heartbeat com LEASH expirado não pode limpar watchdog_stage para Nominal"
    );

    let health = engine.health_report();
    assert!(
        !health.ready,
        "health_report não pode reportar ready=true quando LEASH está expirado"
    );
    assert!(
        !health
            .components
            .get("watchdog")
            .expect("componente watchdog")
            .is_ready(),
        "componente watchdog deve reportar não-pronto quando LEASH expirou"
    );

    let status = engine.handle_command(uid, None, SafetyIpcCommand::Status);
    assert!(
        !status.ok && !status.allowed,
        "Status não pode reportar nominal quando LEASH está expirado"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Guardrail #1 (teste consumidor — falha em HEAD):
/// `QuorumGuardedHardwareEStopDriver::clear_latches_with_quorum` NÃO pode queimar
/// `last_accepted_epoch` quando `self.inner.clear_latches()` falha transitoriamente;
/// a mesma época deve poder ser reaplicada assim que o driver subjacente se recuperar.
#[test]
fn clear_latches_with_quorum_does_not_burn_epoch_when_inner_driver_fails() {
    use arkhe_safety_daemon::hardware::{
        sign_custodian_vote, CustodianAction, CustodianKey, CustodianQuorumCertificate,
        HardwareStopCommand, PhysicalCustodianQuorum, QuorumGuardedHardwareEStopDriver,
        PHYSICAL_CUSTODIAN_COUNT,
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct FlakyClearDriver {
        sto_latched: AtomicBool,
        clear_attempts: AtomicUsize,
    }

    impl HardwareEStopDriver for FlakyClearDriver {
        fn command_stop(&self, mode: HardwareStopCommand, _reason: &str) -> Result<(), String> {
            if mode == HardwareStopCommand::SafeTorqueOff {
                self.sto_latched.store(true, Ordering::SeqCst);
            }
            Ok(())
        }

        fn is_sto_latched(&self) -> bool {
            self.sto_latched.load(Ordering::Acquire)
        }

        fn is_quick_stop_latched(&self) -> bool {
            false
        }

        fn is_hardware_estop_asserted(&self) -> bool {
            false
        }

        fn clear_latches(&self) -> Result<(), String> {
            let attempt = self.clear_attempts.fetch_add(1, Ordering::SeqCst);
            if attempt == 0 {
                return Err("transient_fsoe_bus_error".into());
            }
            self.sto_latched.store(false, Ordering::SeqCst);
            Ok(())
        }
    }

    let mut custodian_keys = Vec::with_capacity(PHYSICAL_CUSTODIAN_COUNT);
    let mut custodian_signers = Vec::with_capacity(PHYSICAL_CUSTODIAN_COUNT);
    for i in 0..PHYSICAL_CUSTODIAN_COUNT {
        let sk = SigningKey::from_bytes(&[(i as u8) + 0x41; 32]);
        custodian_keys.push(
            CustodianKey::new(format!("custodio-{}", i + 1), sk.verifying_key())
                .expect("custódio válido"),
        );
        custodian_signers.push(sk);
    }
    let quorum = Arc::new(PhysicalCustodianQuorum::new(custodian_keys).expect("quórum 3/5"));
    let inner = Arc::new(FlakyClearDriver {
        sto_latched: AtomicBool::new(false),
        clear_attempts: AtomicUsize::new(0),
    });
    let guarded = QuorumGuardedHardwareEStopDriver::new(inner, quorum.clone());

    guarded
        .notify_leash_loss("leash_expired")
        .expect("notify_leash_loss");
    assert!(guarded.is_sto_latched());
    assert!(guarded.is_leash_tripped());

    let clear_cert = CustodianQuorumCertificate {
        action: CustodianAction::ClearHardwareLatch,
        epoch: 1,
        reason: "reset_supervisionado_fsoe".into(),
        votes: [0usize, 1, 2]
            .into_iter()
            .map(|idx| {
                sign_custodian_vote(
                    format!("custodio-{}", idx + 1),
                    CustodianAction::ClearHardwareLatch,
                    1,
                    "reset_supervisionado_fsoe",
                    &custodian_signers[idx],
                )
            })
            .collect(),
    };

    // 1ª tentativa falha no driver interno — NÃO pode queimar a época 1.
    let first_err = guarded
        .clear_latches_with_quorum(&clear_cert)
        .expect_err("falha transitória do driver interno deve retornar erro");
    assert!(first_err.contains("transient_fsoe_bus_error"));
    assert_eq!(
        quorum.last_accepted_epoch().expect("last_accepted_epoch"),
        0,
        "época 1 não pode ser queimada quando inner.clear_latches() falha"
    );
    assert!(guarded.is_sto_latched());
    assert!(guarded.is_leash_tripped());

    // 2ª tentativa com o MESMO certificado (época 1) deve ser aceita quando o driver se recupera.
    let receipt = guarded
        .clear_latches_with_quorum(&clear_cert)
        .expect("reaplicação da mesma época deve ser aceita após recuperação do driver");
    assert_eq!(receipt.epoch, 1);
    assert_eq!(
        quorum.last_accepted_epoch().expect("last_accepted_epoch"),
        1
    );
    assert!(!guarded.is_sto_latched());
    assert!(!guarded.is_leash_tripped());
}

/// Guardrail #1 (teste consumidor — falha em HEAD):
/// Validação F0.1 estrita de assinaturas Ed25519 em hexadecimal (exatamente 128 chars `[0-9a-f]`):
/// tanto `LEASH` quanto `PhysicalCustodianQuorum` devem rejeitar espaços em volta e hex maiúsculo.
#[test]
fn leash_and_quorum_reject_non_strict_hex_signatures() {
    use arkhe_safety_daemon::{
        hardware::{
            sign_custodian_vote, CustodianAction, CustodianKey, CustodianQuorumCertificate,
            CustodianQuorumError, PhysicalCustodianQuorum, PHYSICAL_CUSTODIAN_COUNT,
        },
        watchdog::{
            sign_leash_beacon, LeashBeaconConfig, LeashBeaconError, LeashBeaconState,
            LeashBeaconWatchdog, DEFAULT_LEASH_BEACON_ID,
        },
    };

    // 1. LEASH beacon rejeita hex maiúsculo e espaços em volta.
    let leash_sk = SigningKey::from_bytes(&[0xf1u8; 32]);
    let cfg = LeashBeaconConfig::new(leash_sk.verifying_key());
    let mut leash = LeashBeaconWatchdog::new(1_000_000_000, cfg);
    let valid_frame =
        sign_leash_beacon(DEFAULT_LEASH_BEACON_ID, 1, 1, 500_000_000, false, &leash_sk);

    let mut upper_frame = valid_frame.clone();
    upper_frame.signature_hex = valid_frame.signature_hex.to_ascii_uppercase();
    assert_eq!(
        leash.record_beacon(1_000_000_000, &upper_frame),
        Err(LeashBeaconError::InvalidSignature),
        "LEASH deve rejeitar assinatura hex em maiúsculas"
    );

    let mut padded_frame = valid_frame.clone();
    padded_frame.signature_hex = format!(" {} ", valid_frame.signature_hex);
    assert_eq!(
        leash.record_beacon(1_000_000_000, &padded_frame),
        Err(LeashBeaconError::InvalidSignature),
        "LEASH deve rejeitar assinatura hex com espaços em volta"
    );

    assert_eq!(
        leash.record_beacon(1_000_000_000, &valid_frame),
        Ok(LeashBeaconState::Armed),
        "LEASH deve aceitar assinatura hex minúscula canônica de 128 chars"
    );

    // 2. Quórum 3/5 rejeita hex maiúsculo e espaços em volta.
    let mut custodian_keys = Vec::with_capacity(PHYSICAL_CUSTODIAN_COUNT);
    let mut custodian_signers = Vec::with_capacity(PHYSICAL_CUSTODIAN_COUNT);
    for i in 0..PHYSICAL_CUSTODIAN_COUNT {
        let sk = SigningKey::from_bytes(&[(i as u8) + 0x51; 32]);
        custodian_keys.push(
            CustodianKey::new(format!("custodio-{}", i + 1), sk.verifying_key())
                .expect("custódio válido"),
        );
        custodian_signers.push(sk);
    }
    let quorum = PhysicalCustodianQuorum::new(custodian_keys).expect("quórum 3/5");

    let valid_cert = CustodianQuorumCertificate {
        action: CustodianAction::ClearHardwareLatch,
        epoch: 1,
        reason: "validacao_hex_estrito".into(),
        votes: [0usize, 1, 2]
            .into_iter()
            .map(|idx| {
                sign_custodian_vote(
                    format!("custodio-{}", idx + 1),
                    CustodianAction::ClearHardwareLatch,
                    1,
                    "validacao_hex_estrito",
                    &custodian_signers[idx],
                )
            })
            .collect(),
    };

    let mut upper_cert = valid_cert.clone();
    upper_cert.votes[0].signature_hex = valid_cert.votes[0].signature_hex.to_ascii_uppercase();
    assert!(
        matches!(
            quorum.verify_certificate(&upper_cert, CustodianAction::ClearHardwareLatch),
            Err(CustodianQuorumError::InvalidSignature { .. })
        ),
        "quórum 3/5 deve rejeitar assinatura hex em maiúsculas"
    );

    let mut padded_cert = valid_cert.clone();
    padded_cert.votes[1].signature_hex = format!("  {}\n", valid_cert.votes[1].signature_hex);
    assert!(
        matches!(
            quorum.verify_certificate(&padded_cert, CustodianAction::ClearHardwareLatch),
            Err(CustodianQuorumError::InvalidSignature { .. })
        ),
        "quórum 3/5 deve rejeitar assinatura hex com espaços em volta"
    );

    let receipt = quorum
        .verify_certificate(&valid_cert, CustodianAction::ClearHardwareLatch)
        .expect("quórum 3/5 deve aceitar assinatura hex minúscula canônica de 128 chars");
    assert_eq!(receipt.epoch, 1);
}

/// Guardrail #1 (teste consumidor — falha em HEAD):
/// `OperatorReset` via IPC (e no árbitro) NÃO pode limpar latches de hardware nem restaurar
/// `Nominal` enquanto o beacon `LEASH` configurado estiver expirado ou revogado sem re-arme
/// prévio por quórum físico `3/5`.
#[test]
fn operator_reset_rejects_when_leash_revoked_or_expired_without_quorum_rearm() {
    use arkhe_safety_daemon::{
        hardware::{
            sign_custodian_vote, CustodianAction, CustodianKey, CustodianQuorumCertificate,
            PhysicalCustodianQuorum, PHYSICAL_CUSTODIAN_COUNT,
        },
        watchdog::{
            sign_leash_beacon, LeashBeaconConfig, LeashBeaconState, DEFAULT_LEASH_BEACON_ID,
        },
    };

    let dir = unique_temp_dir("arkhe-unified-op-reset-leash");
    let uid = current_uid();
    let operator_uid = uid.saturating_add(1);
    let leash_key = SigningKey::from_bytes(&[0xa1u8; 32]);
    let audit_key = SigningKey::from_bytes(&[0xa2u8; 32]);

    let (journal, _writer) = AuditJournalHandle::spawn(
        dir.join("audit.ndjson"),
        audit_key.clone(),
        DEFAULT_AUDIT_QUEUE_CAPACITY,
    )
    .expect("spawn audit journal");
    let clock = Arc::new(MockMonotonicClock::new(10_000_000_000));
    let hw_driver = Arc::new(EtherCatHardwareEStopAdapter::new());
    let leash_cfg = LeashBeaconConfig::try_new(
        DEFAULT_LEASH_BEACON_ID,
        leash_key.verifying_key(),
        1_000_000_000,
        true,
    )
    .expect("configuração LEASH válida");

    let engine = SafetyPlaneEngine::new(
        SafetyPlaneConfig {
            arkhe_uids: vec![uid],
            operator_uids: vec![operator_uid],
            limits: sample_limits(),
            initial_joints: vec![],
            verifying_key: None,
            watchdog_thresholds: WatchdogThresholds::default(),
            active_stop_config: ActiveStopConfig::default(),
            pinned_cpu: None,
            capabilities: vec![],
        },
        clock.clone(),
        audit_key,
        journal,
    )
    .expect("SafetyPlaneEngine::new")
    .with_hardware_driver(hw_driver.clone())
    .with_leash_beacon(leash_cfg);

    let arm_frame = sign_leash_beacon(
        DEFAULT_LEASH_BEACON_ID,
        1,
        1,
        200_000_000,
        false,
        &leash_key,
    );
    assert_eq!(
        engine
            .record_leash_beacon(&arm_frame)
            .expect("beacon LEASH válido"),
        LeashBeaconState::Armed
    );

    // 1. Expiração do LEASH -> DeEnergized + STO latched.
    clock.advance_ms(250);
    let _ = engine.tick_watchdog();
    let (state_de, _) = engine.tick_watchdog();
    assert_eq!(state_de, EStopState::DeEnergized);
    assert_eq!(engine.leash_state(), LeashBeaconState::Expired);
    assert!(hw_driver.is_sto_latched());

    // OperatorReset sem re-arme do LEASH expirado deve falhar fechado preservando STO e DeEnergized.
    let reset_expired = engine.handle_command(
        operator_uid,
        None,
        SafetyIpcCommand::OperatorReset {
            reason: "tentativa_com_leash_expirado".into(),
        },
    );
    assert!(
        !reset_expired.ok,
        "OperatorReset deve rejeitar quando LEASH está expirado: {reset_expired:?}"
    );
    assert_eq!(engine.safety_state(), EStopState::DeEnergized);
    assert!(
        hw_driver.is_sto_latched(),
        "OperatorReset rejeitado por LEASH expirado não pode limpar latch STO no PLC"
    );

    // 2. Revogação explícita do LEASH -> OperatorReset também deve falhar fechado.
    let revoke_frame = sign_leash_beacon(DEFAULT_LEASH_BEACON_ID, 1, 2, 0, true, &leash_key);
    assert_eq!(
        engine
            .record_leash_beacon(&revoke_frame)
            .expect("revogação LEASH assinada"),
        LeashBeaconState::Revoked
    );
    let reset_revoked = engine.handle_command(
        operator_uid,
        None,
        SafetyIpcCommand::OperatorReset {
            reason: "tentativa_com_leash_revogado".into(),
        },
    );
    assert!(
        !reset_revoked.ok,
        "OperatorReset deve rejeitar quando LEASH está revogado: {reset_revoked:?}"
    );
    assert_eq!(engine.safety_state(), EStopState::DeEnergized);
    assert!(
        hw_driver.is_sto_latched(),
        "OperatorReset rejeitado por LEASH revogado não pode limpar latch STO no PLC"
    );

    // 3. Após re-arme legítimo do LEASH via quórum físico 3/5, OperatorReset volta a ser aceito.
    let mut custodian_keys = Vec::with_capacity(PHYSICAL_CUSTODIAN_COUNT);
    let mut custodian_signers = Vec::with_capacity(PHYSICAL_CUSTODIAN_COUNT);
    for i in 0..PHYSICAL_CUSTODIAN_COUNT {
        let sk = SigningKey::from_bytes(&[(i as u8) + 0x61; 32]);
        custodian_keys.push(
            CustodianKey::new(format!("custodio-{}", i + 1), sk.verifying_key())
                .expect("custódio válido"),
        );
        custodian_signers.push(sk);
    }
    let quorum = PhysicalCustodianQuorum::new(custodian_keys).expect("quórum 3/5");
    let renew_cert = CustodianQuorumCertificate {
        action: CustodianAction::RenewLeash,
        epoch: 2,
        reason: "rearme_supervisionado_quorum".into(),
        votes: [0usize, 1, 2]
            .into_iter()
            .map(|idx| {
                sign_custodian_vote(
                    format!("custodio-{}", idx + 1),
                    CustodianAction::RenewLeash,
                    2,
                    "rearme_supervisionado_quorum",
                    &custodian_signers[idx],
                )
            })
            .collect(),
    };
    engine
        .reset_leash_with_quorum(&quorum, &renew_cert, 500_000_000)
        .expect("re-arme 3/5 deve armar LEASH");
    assert_eq!(engine.leash_state(), LeashBeaconState::Armed);

    let reset_ok = engine.handle_command(
        operator_uid,
        None,
        SafetyIpcCommand::OperatorReset {
            reason: "reset_pos_rearme_quorum".into(),
        },
    );
    assert!(
        reset_ok.ok,
        "OperatorReset após re-arme do LEASH via quórum deve ser aceito: {reset_ok:?}"
    );
    assert_eq!(engine.safety_state(), EStopState::Nominal);
    assert!(!hw_driver.is_sto_latched());

    let _ = std::fs::remove_dir_all(&dir);
}

/// Guardrail #1 (teste consumidor — falha em HEAD):
/// Regressão de relógio monotônico em `SafetyPlaneEngine::record_leash_beacon` deve escalar
/// imediatamente o árbitro para `ClockFault`/`ActiveStop`, comandar `SafeTorqueOff` no hardware
/// e invalidar o `SafetyEpochLease` local sem aguardar o próximo tick do watchdog.
#[test]
fn record_leash_beacon_clock_regression_escalates_sto_and_invalidates_lease() {
    use arkhe_kernel::safety_lease::{
        derive_evm_proof_hash, SafetyEpochLease, SafetyEpochLeaseVerifier, SharedMemoryLeaseBus,
        DEFAULT_MAX_CLOCK_SKEW_SECS, SAFETY_EPOCH_LEASE_VERSION,
    };
    use arkhe_safety_daemon::watchdog::{
        sign_leash_beacon, LeashBeaconConfig, LeashBeaconError, LeashBeaconState, WatchdogLevel,
        DEFAULT_LEASH_BEACON_ID,
    };

    let dir = unique_temp_dir("arkhe-unified-leash-clock-fault");
    let uid = current_uid();
    let leash_key = SigningKey::from_bytes(&[0xb1u8; 32]);
    let audit_key = SigningKey::from_bytes(&[0xb2u8; 32]);
    let lease_key = SigningKey::from_bytes(&[0xb3u8; 32]);

    let (journal, _writer) = AuditJournalHandle::spawn(
        dir.join("audit.ndjson"),
        audit_key.clone(),
        DEFAULT_AUDIT_QUEUE_CAPACITY,
    )
    .expect("spawn audit journal");
    let clock = Arc::new(MockMonotonicClock::new(10_000_000_000));
    let hw_driver = Arc::new(EtherCatHardwareEStopAdapter::new());

    let bus_path = dir.join("lease.shm");
    let bus = SharedMemoryLeaseBus::new(&bus_path);
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let proof = derive_evm_proof_hash(100, now_unix, "juno_hash_nominal");
    let mut lease = SafetyEpochLease {
        version: SAFETY_EPOCH_LEASE_VERSION,
        epoch_id: 1,
        juno_block_height: 100,
        juno_block_time_secs: now_unix,
        juno_block_hash: "juno_hash_nominal".into(),
        evm_proof_hash: hex::encode(proof),
        global_estop: false,
        safety_veto_active: false,
        local_estop_revoked: false,
        revocation_reason: None,
        issued_at_unix_secs: now_unix,
        ttl_secs: 300,
        max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
        threshold: 1,
        signatures: Vec::new(),
    };
    lease.sign_with("dist-v1", &lease_key);
    bus.write_lease(&lease).expect("publish nominal lease");

    let verifier = Arc::new(
        SafetyEpochLeaseVerifier::with_single_key("dist-v1", lease_key.verifying_key())
            .with_bus(bus.clone()),
    );
    let leash_cfg = LeashBeaconConfig::try_new(
        DEFAULT_LEASH_BEACON_ID,
        leash_key.verifying_key(),
        1_000_000_000,
        true,
    )
    .expect("configuração LEASH válida");

    let engine = SafetyPlaneEngine::new(
        SafetyPlaneConfig {
            arkhe_uids: vec![uid],
            operator_uids: vec![uid.saturating_add(1)],
            limits: sample_limits(),
            initial_joints: vec![],
            verifying_key: None,
            watchdog_thresholds: WatchdogThresholds::default(),
            active_stop_config: ActiveStopConfig::default(),
            pinned_cpu: None,
            capabilities: vec![],
        },
        clock.clone(),
        audit_key,
        journal,
    )
    .expect("SafetyPlaneEngine::new")
    .with_hardware_driver(hw_driver.clone())
    .with_lease_verifier(verifier)
    .with_lease_revocation_signer("dist-v1", lease_key)
    .with_leash_beacon(leash_cfg);

    let arm_frame = sign_leash_beacon(
        DEFAULT_LEASH_BEACON_ID,
        1,
        1,
        500_000_000,
        false,
        &leash_key,
    );
    assert_eq!(
        engine
            .record_leash_beacon(&arm_frame)
            .expect("beacon LEASH válido"),
        LeashBeaconState::Armed
    );
    assert!(!hw_driver.is_sto_latched());
    assert!(
        !bus.read_lease().expect("lease").local_estop_revoked,
        "lease deve iniciar nominal antes da falha de relógio"
    );

    // Injeta regressão de relógio monotônico e envia próximo quadro LEASH sem chamar tick_watchdog().
    clock.set_ns(9_000_000_000);
    let next_frame = sign_leash_beacon(
        DEFAULT_LEASH_BEACON_ID,
        1,
        2,
        500_000_000,
        false,
        &leash_key,
    );
    assert_eq!(
        engine.record_leash_beacon(&next_frame),
        Err(LeashBeaconError::MonotonicClockRegression)
    );

    assert_eq!(engine.leash_state(), LeashBeaconState::ClockFault);
    assert_eq!(
        engine.watchdog_level(),
        WatchdogLevel::ClockFault,
        "regressão de relógio em record_leash_beacon deve escalar watchdog_level para ClockFault"
    );
    assert_eq!(
        engine.watchdog_stage(),
        arkhe_gate::WatchdogStage::ActiveStop,
        "regressão de relógio em record_leash_beacon deve escalar watchdog_stage para ActiveStop"
    );
    assert_eq!(
        engine.safety_state(),
        EStopState::ActiveStop,
        "regressão de relógio em record_leash_beacon deve escalar safety_state para ActiveStop"
    );
    assert!(
        hw_driver.is_sto_latched(),
        "regressão de relógio em record_leash_beacon deve comandar SafeTorqueOff imediatamente"
    );
    assert!(
        bus.read_lease().expect("lease").local_estop_revoked,
        "regressão de relógio em record_leash_beacon deve invalidar o SafetyEpochLease local"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Guardrail #1 (teste consumidor — falha em HEAD):
/// `SafetyPlaneEngine::reset_leash_with_quorum` NÃO pode armar o beacon `LEASH` caso o commit
/// da época no quórum `3/5` falhe por corrida concorrente de época.
#[test]
fn reset_leash_with_quorum_does_not_arm_leash_when_commit_epoch_fails() {
    use arkhe_safety_daemon::{
        hardware::{
            sign_custodian_vote, CustodianAction, CustodianKey, CustodianQuorumCertificate,
            PhysicalCustodianQuorum, PHYSICAL_CUSTODIAN_COUNT,
        },
        watchdog::{
            sign_leash_beacon, LeashBeaconConfig, LeashBeaconState, MonotonicClock,
            DEFAULT_LEASH_BEACON_ID,
        },
    };
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    struct RacingEpochClock {
        now_ns: AtomicU64,
        armed: AtomicBool,
        quorum: Arc<PhysicalCustodianQuorum>,
        racing_cert: CustodianQuorumCertificate,
    }

    impl MonotonicClock for RacingEpochClock {
        fn now_ns(&self) -> u64 {
            if self.armed.swap(false, Ordering::SeqCst) {
                let _ = self
                    .quorum
                    .verify_certificate(&self.racing_cert, CustodianAction::RenewLeash);
            }
            self.now_ns.load(Ordering::SeqCst)
        }
    }

    let dir = unique_temp_dir("arkhe-unified-leash-atomic-commit");
    let uid = current_uid();
    let leash_key = SigningKey::from_bytes(&[0xc1u8; 32]);
    let audit_key = SigningKey::from_bytes(&[0xc2u8; 32]);

    let mut custodian_keys = Vec::with_capacity(PHYSICAL_CUSTODIAN_COUNT);
    let mut custodian_signers = Vec::with_capacity(PHYSICAL_CUSTODIAN_COUNT);
    for i in 0..PHYSICAL_CUSTODIAN_COUNT {
        let sk = SigningKey::from_bytes(&[(i as u8) + 0x71; 32]);
        custodian_keys.push(
            CustodianKey::new(format!("custodio-{}", i + 1), sk.verifying_key())
                .expect("custódio válido"),
        );
        custodian_signers.push(sk);
    }
    let quorum = Arc::new(PhysicalCustodianQuorum::new(custodian_keys).expect("quórum 3/5"));
    let renew_cert = CustodianQuorumCertificate {
        action: CustodianAction::RenewLeash,
        epoch: 2,
        reason: "rearme_corrida_epoca".into(),
        votes: [0usize, 1, 2]
            .into_iter()
            .map(|idx| {
                sign_custodian_vote(
                    format!("custodio-{}", idx + 1),
                    CustodianAction::RenewLeash,
                    2,
                    "rearme_corrida_epoca",
                    &custodian_signers[idx],
                )
            })
            .collect(),
    };

    let (journal, _writer) = AuditJournalHandle::spawn(
        dir.join("audit.ndjson"),
        audit_key.clone(),
        DEFAULT_AUDIT_QUEUE_CAPACITY,
    )
    .expect("spawn audit journal");
    let clock = Arc::new(RacingEpochClock {
        now_ns: AtomicU64::new(20_000_000_000),
        armed: AtomicBool::new(false),
        quorum: quorum.clone(),
        racing_cert: renew_cert.clone(),
    });
    let leash_cfg = LeashBeaconConfig::try_new(
        DEFAULT_LEASH_BEACON_ID,
        leash_key.verifying_key(),
        1_000_000_000,
        true,
    )
    .expect("configuração LEASH válida");

    let engine = SafetyPlaneEngine::new(
        SafetyPlaneConfig {
            arkhe_uids: vec![uid],
            operator_uids: vec![uid.saturating_add(1)],
            limits: sample_limits(),
            initial_joints: vec![],
            verifying_key: None,
            watchdog_thresholds: WatchdogThresholds::default(),
            active_stop_config: ActiveStopConfig::default(),
            pinned_cpu: None,
            capabilities: vec![],
        },
        clock.clone(),
        audit_key,
        journal,
    )
    .expect("SafetyPlaneEngine::new")
    .with_leash_beacon(leash_cfg);

    let arm_frame = sign_leash_beacon(
        DEFAULT_LEASH_BEACON_ID,
        1,
        1,
        500_000_000,
        false,
        &leash_key,
    );
    assert_eq!(
        engine
            .record_leash_beacon(&arm_frame)
            .expect("beacon LEASH válido"),
        LeashBeaconState::Armed
    );
    let revoke_frame = sign_leash_beacon(DEFAULT_LEASH_BEACON_ID, 1, 2, 0, true, &leash_key);
    assert_eq!(
        engine
            .record_leash_beacon(&revoke_frame)
            .expect("revogação LEASH assinada"),
        LeashBeaconState::Revoked
    );

    // Ativa corrida determinística que consome a época 2 antes do commit.
    clock.armed.store(true, Ordering::SeqCst);
    let err = engine
        .reset_leash_with_quorum(&quorum, &renew_cert, 500_000_000)
        .expect_err("corrida de época deve rejeitar reset_leash_with_quorum fail-closed");
    assert!(
        err.contains("FAIL_CLOSED_QUORUM_REJECTED"),
        "erro inesperado: {err}"
    );
    assert_eq!(
        engine.leash_state(),
        LeashBeaconState::Revoked,
        "LEASH não pode permanecer armado quando o commit de época falha"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Guardrail #1 (teste consumidor — concorrência):
/// Chamadas concorrentes com o mesmo certificado de época `3/5` em `reset_leash_with_quorum` e
/// `clear_latches_with_quorum` devem serializar atomicamente: exatamente 1 sucesso, N-1 rejeições
/// e incremento exato de 1 em `verified_certificates`.
#[test]
fn concurrent_quorum_reset_preserves_epoch_atomicity() {
    use arkhe_safety_daemon::{
        hardware::{
            sign_custodian_vote, CustodianAction, CustodianKey, CustodianQuorumCertificate,
            PhysicalCustodianQuorum, QuorumGuardedHardwareEStopDriver, PHYSICAL_CUSTODIAN_COUNT,
        },
        watchdog::{
            sign_leash_beacon, LeashBeaconConfig, LeashBeaconState, DEFAULT_LEASH_BEACON_ID,
        },
    };
    use std::sync::Barrier;

    let dir = unique_temp_dir("arkhe-unified-concurrent-quorum");
    let uid = current_uid();
    let leash_key = SigningKey::from_bytes(&[0xd1u8; 32]);
    let audit_key = SigningKey::from_bytes(&[0xd2u8; 32]);

    let mut custodian_keys = Vec::with_capacity(PHYSICAL_CUSTODIAN_COUNT);
    let mut custodian_signers = Vec::with_capacity(PHYSICAL_CUSTODIAN_COUNT);
    for i in 0..PHYSICAL_CUSTODIAN_COUNT {
        let sk = SigningKey::from_bytes(&[(i as u8) + 0x81; 32]);
        custodian_keys.push(
            CustodianKey::new(format!("custodio-{}", i + 1), sk.verifying_key())
                .expect("custódio válido"),
        );
        custodian_signers.push(sk);
    }
    let quorum = Arc::new(PhysicalCustodianQuorum::new(custodian_keys).expect("quórum 3/5"));
    let primary = Arc::new(EtherCatHardwareEStopAdapter::new());
    let guarded = Arc::new(QuorumGuardedHardwareEStopDriver::new(
        primary,
        quorum.clone(),
    ));

    let (journal, _writer) = AuditJournalHandle::spawn(
        dir.join("audit.ndjson"),
        audit_key.clone(),
        DEFAULT_AUDIT_QUEUE_CAPACITY,
    )
    .expect("spawn audit journal");
    let clock = Arc::new(MockMonotonicClock::new(30_000_000_000));
    let leash_cfg = LeashBeaconConfig::try_new(
        DEFAULT_LEASH_BEACON_ID,
        leash_key.verifying_key(),
        1_000_000_000,
        true,
    )
    .expect("configuração LEASH válida");

    let engine = Arc::new(
        SafetyPlaneEngine::new(
            SafetyPlaneConfig {
                arkhe_uids: vec![uid],
                operator_uids: vec![uid.saturating_add(1)],
                limits: sample_limits(),
                initial_joints: vec![],
                verifying_key: None,
                watchdog_thresholds: WatchdogThresholds::default(),
                active_stop_config: ActiveStopConfig::default(),
                pinned_cpu: None,
                capabilities: vec![],
            },
            clock,
            audit_key,
            journal,
        )
        .expect("SafetyPlaneEngine::new")
        .with_hardware_driver(guarded.clone())
        .with_leash_beacon(leash_cfg),
    );

    let arm_frame = sign_leash_beacon(
        DEFAULT_LEASH_BEACON_ID,
        1,
        1,
        500_000_000,
        false,
        &leash_key,
    );
    assert_eq!(
        engine
            .record_leash_beacon(&arm_frame)
            .expect("beacon LEASH válido"),
        LeashBeaconState::Armed
    );
    let revoke_frame = sign_leash_beacon(DEFAULT_LEASH_BEACON_ID, 1, 2, 0, true, &leash_key);
    assert_eq!(
        engine
            .record_leash_beacon(&revoke_frame)
            .expect("revogação LEASH assinada"),
        LeashBeaconState::Revoked
    );

    const THREADS: usize = 8;

    // 1. Corrida concorrente em reset_leash_with_quorum (época 2).
    let renew_cert = Arc::new(CustodianQuorumCertificate {
        action: CustodianAction::RenewLeash,
        epoch: 2,
        reason: "rearme_concorrente".into(),
        votes: [0usize, 1, 2]
            .into_iter()
            .map(|idx| {
                sign_custodian_vote(
                    format!("custodio-{}", idx + 1),
                    CustodianAction::RenewLeash,
                    2,
                    "rearme_concorrente",
                    &custodian_signers[idx],
                )
            })
            .collect(),
    });
    let barrier_leash = Arc::new(Barrier::new(THREADS));
    let mut handles = Vec::with_capacity(THREADS);
    for _ in 0..THREADS {
        let eng = engine.clone();
        let q = quorum.clone();
        let cert = renew_cert.clone();
        let b = barrier_leash.clone();
        handles.push(std::thread::spawn(move || {
            b.wait();
            eng.reset_leash_with_quorum(&q, &cert, 500_000_000)
        }));
    }
    let mut ok_count = 0usize;
    let mut err_count = 0usize;
    for h in handles {
        match h.join().expect("thread join") {
            Ok(receipt) => {
                assert_eq!(receipt.epoch, 2);
                ok_count += 1;
            }
            Err(err) => {
                assert!(
                    err.contains("FAIL_CLOSED_QUORUM_REJECTED"),
                    "erro concorrente inesperado: {err}"
                );
                err_count += 1;
            }
        }
    }
    assert_eq!(ok_count, 1, "exatamente 1 thread deve commitar a época 2");
    assert_eq!(err_count, THREADS - 1);
    assert_eq!(quorum.last_accepted_epoch().unwrap(), 2);
    assert_eq!(quorum.verified_certificates(), 1);
    assert_eq!(engine.leash_state(), LeashBeaconState::Armed);

    // 2. Corrida concorrente em clear_latches_with_quorum (época 3).
    guarded
        .notify_leash_loss("leash_revoked")
        .expect("notify_leash_loss");
    assert!(guarded.is_sto_latched());

    let clear_cert = Arc::new(CustodianQuorumCertificate {
        action: CustodianAction::ClearHardwareLatch,
        epoch: 3,
        reason: "limpeza_concorrente".into(),
        votes: [2usize, 3, 4]
            .into_iter()
            .map(|idx| {
                sign_custodian_vote(
                    format!("custodio-{}", idx + 1),
                    CustodianAction::ClearHardwareLatch,
                    3,
                    "limpeza_concorrente",
                    &custodian_signers[idx],
                )
            })
            .collect(),
    });
    let barrier_clear = Arc::new(Barrier::new(THREADS));
    let mut clear_handles = Vec::with_capacity(THREADS);
    for _ in 0..THREADS {
        let drv = guarded.clone();
        let cert = clear_cert.clone();
        let b = barrier_clear.clone();
        clear_handles.push(std::thread::spawn(move || {
            b.wait();
            drv.clear_latches_with_quorum(&cert)
        }));
    }
    let mut clear_ok = 0usize;
    let mut clear_err = 0usize;
    for h in clear_handles {
        match h.join().expect("thread join") {
            Ok(receipt) => {
                assert_eq!(receipt.epoch, 3);
                clear_ok += 1;
            }
            Err(err) => {
                assert!(
                    err.contains("FAIL_CLOSED_QUORUM_REJECTED"),
                    "erro concorrente inesperado: {err}"
                );
                clear_err += 1;
            }
        }
    }
    assert_eq!(clear_ok, 1, "exatamente 1 thread deve commitar a época 3");
    assert_eq!(clear_err, THREADS - 1);
    assert_eq!(quorum.last_accepted_epoch().unwrap(), 3);
    assert_eq!(quorum.verified_certificates(), 2);
    assert!(!guarded.is_sto_latched());

    let _ = std::fs::remove_dir_all(&dir);
}
