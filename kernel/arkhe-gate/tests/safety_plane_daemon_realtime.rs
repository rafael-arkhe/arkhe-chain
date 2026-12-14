#![cfg(all(feature = "daemon", unix))]

use arkhe_gate::{
    audit::{verify_audit_log_file, AuditEventKind},
    ipc::{SafetyPlaneRequest, SafetyPlaneResponse},
    REJECTED_AUTHORITY_VIOLATION, REJECTED_ESTOP_ACTIVE,
};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn unique_temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn wait_for_socket(socket_path: &Path, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if UnixStream::connect(socket_path).is_ok() {
            return;
        }
        thread::sleep(Duration::from_millis(5));
    }
    panic!(
        "timed out waiting for safety_plane_daemon socket at {}",
        socket_path.display()
    );
}

fn send_request(socket_path: &Path, req: &SafetyPlaneRequest) -> SafetyPlaneResponse {
    let mut stream = UnixStream::connect(socket_path).expect("connect to daemon socket");
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .expect("set write timeout");
    let mut payload = serde_json::to_vec(req).expect("serialize request");
    payload.push(b'\n');
    stream.write_all(&payload).expect("write request");
    stream.flush().expect("flush request");

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = reader.read_line(&mut line).expect("read response line");
    assert!(n > 0, "daemon closed connection without response");
    serde_json::from_str::<SafetyPlaneResponse>(line.trim()).expect("parse daemon JSON response")
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn realtime_monotonic_watchdog_transitions_and_audit_chain() {
    let dir = unique_temp_dir("arkhe_gate_rt_watchdog");
    let sock = dir.join("safety.sock");
    let audit = dir.join("audit.ndjson");
    let estop = dir.join("estop.signal");

    let bin = env!("CARGO_BIN_EXE_safety_plane_daemon");
    let child = Command::new(bin)
        .arg("--socket")
        .arg(&sock)
        .arg("--audit-log")
        .arg(&audit)
        .arg("--estop-file")
        .arg(&estop)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn safety_plane_daemon");
    let mut guard = ChildGuard(child);

    wait_for_socket(&sock, Duration::from_secs(2));

    // Refresh heartbeat and verify NOMINAL.
    let hb = send_request(&sock, &SafetyPlaneRequest::Heartbeat);
    assert!(
        hb.ok && hb.allowed,
        "expected nominal heartbeat ack: {hb:?}"
    );
    assert_eq!(hb.stage, "NOMINAL");

    // CG-3: Disable and ModifyLimits must be rejected with REJECTED_AUTHORITY_VIOLATION.
    let dis = send_request(&sock, &SafetyPlaneRequest::Disable);
    assert!(!dis.ok && !dis.allowed);
    assert_eq!(dis.code.as_deref(), Some(REJECTED_AUTHORITY_VIOLATION));
    assert!(dis.receipt.is_some());

    let mod_lim = send_request(
        &sock,
        &SafetyPlaneRequest::ModifyLimits {
            max_torque_nm: 999.0,
        },
    );
    assert!(!mod_lim.ok && !mod_lim.allowed);
    assert_eq!(mod_lim.code.as_deref(), Some(REJECTED_AUTHORITY_VIOLATION));
    assert_eq!(mod_lim.authority_violations, 2);

    // Refresh heartbeat immediately before testing nominal clamp.
    let _ = send_request(&sock, &SafetyPlaneRequest::Heartbeat);
    let act = send_request(
        &sock,
        &SafetyPlaneRequest::Actuate {
            torque_nm: 150.0,
            velocity_radps: 12.0,
            position_rad: 5.0,
        },
    );
    assert!(act.ok, "actuate should return clamped response: {act:?}");
    let clamped = act.clamped.expect("clamped payload");
    assert_eq!(clamped.torque_nm, 60.0);
    assert_eq!(clamped.velocity_radps, 6.0);
    assert_eq!(clamped.position_rad, 2.5);
    assert_eq!(act.clamp_activations, 1);

    // Stop heartbeats after a fresh anchor and observe real monotonic watchdog escalations:
    // 10 ms -> ACTIVE_STOP, 500 ms -> GUIDED_FALLING, 2000 ms -> DE_ENERGIZED.
    let _ = send_request(&sock, &SafetyPlaneRequest::Heartbeat);
    let t0 = Instant::now();

    thread::sleep(Duration::from_millis(35));
    let s1 = send_request(&sock, &SafetyPlaneRequest::Status);
    assert_eq!(
        s1.stage, "ACTIVE_STOP",
        "expected ACTIVE_STOP after ~35ms without heartbeat: {s1:?}"
    );
    assert!(!s1.allowed);
    let estop_text = fs::read_to_string(&estop).expect("hardware stop sink file written");
    assert!(
        estop_text.contains("ESTOP stage=ACTIVE_STOP"),
        "expected ACTIVE_STOP in estop file, got: {estop_text}"
    );

    let remaining_500 = Duration::from_millis(560).saturating_sub(t0.elapsed());
    thread::sleep(remaining_500);
    let s2 = send_request(&sock, &SafetyPlaneRequest::Status);
    assert_eq!(
        s2.stage, "GUIDED_FALLING",
        "expected GUIDED_FALLING after >=500ms without heartbeat: {s2:?}"
    );
    assert!(!s2.allowed);

    let remaining_2000 = Duration::from_millis(2_080).saturating_sub(t0.elapsed());
    thread::sleep(remaining_2000);
    let s3 = send_request(&sock, &SafetyPlaneRequest::Status);
    assert_eq!(
        s3.stage, "DE_ENERGIZED",
        "expected DE_ENERGIZED after >=2000ms without heartbeat: {s3:?}"
    );
    assert!(!s3.allowed);

    // Cleanly shut down daemon.
    let _ = send_request(&sock, &SafetyPlaneRequest::Shutdown);
    let status = guard.0.wait().expect("wait for daemon shutdown");
    assert!(status.success(), "daemon should exit cleanly on shutdown");

    // Verify full BLAKE3 hash chain + Ed25519 signatures on every audit record (CG-6).
    let records =
        verify_audit_log_file(&audit).expect("audit log chain and signatures must verify");
    assert!(
        records
            .iter()
            .any(|r| r.event == AuditEventKind::DaemonStarted),
        "missing DaemonStarted audit entry"
    );
    assert_eq!(
        records
            .iter()
            .filter(|r| r.event == AuditEventKind::AuthorityViolation)
            .count(),
        2,
        "expected 2 AuthorityViolation audit entries"
    );
    assert!(
        records
            .iter()
            .any(|r| r.event == AuditEventKind::ClampActivation),
        "missing ClampActivation audit entry"
    );
    for expected_stage in ["ACTIVE_STOP", "GUIDED_FALLING", "DE_ENERGIZED"] {
        assert!(
            records
                .iter()
                .any(|r| r.event == AuditEventKind::WatchdogTransition
                    && r.detail.contains(expected_stage)),
            "missing WatchdogTransition to {expected_stage} in audit log"
        );
    }

    // Tamper detection check: corrupting a single byte must fail verification.
    let mut raw = fs::read_to_string(&audit).unwrap();
    raw = raw.replacen("DISABLE", "DISABLX", 1);
    let tampered = dir.join("tampered.ndjson");
    fs::write(&tampered, raw).unwrap();
    assert!(
        verify_audit_log_file(&tampered).is_err(),
        "tampered audit log must fail BLAKE3/Ed25519 verification"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn estop_vetoes_actuation_and_cannot_be_cleared_by_heartbeat() {
    let dir = unique_temp_dir("arkhe_gate_estop_veto");
    let sock = dir.join("safety.sock");
    let audit = dir.join("audit.ndjson");
    let gpio = dir.join("gpio_value");

    let bin = env!("CARGO_BIN_EXE_safety_plane_daemon");
    let child = Command::new(bin)
        .arg("--socket")
        .arg(&sock)
        .arg("--audit-log")
        .arg(&audit)
        .arg("--estop-gpio")
        .arg(&gpio)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn safety_plane_daemon");
    let mut guard = ChildGuard(child);

    wait_for_socket(&sock, Duration::from_secs(2));

    let estop = send_request(
        &sock,
        &SafetyPlaneRequest::TriggerEstop {
            reason: Some("hardware_button_pressed".into()),
        },
    );
    assert!(estop.estop_active && !estop.allowed);
    assert_eq!(estop.stage, "DE_ENERGIZED");
    assert_eq!(fs::read_to_string(&gpio).unwrap(), "1");

    // Heartbeat cannot clear latched E-stop (CG-5).
    let hb = send_request(&sock, &SafetyPlaneRequest::Heartbeat);
    assert!(!hb.ok && !hb.allowed && hb.estop_active);
    assert_eq!(hb.code.as_deref(), Some(REJECTED_ESTOP_ACTIVE));

    // Actuation and pre-dispatch are vetoed.
    let act = send_request(
        &sock,
        &SafetyPlaneRequest::Actuate {
            torque_nm: 5.0,
            velocity_radps: 0.5,
            position_rad: 0.0,
        },
    );
    assert!(!act.ok && !act.allowed);
    assert_eq!(act.code.as_deref(), Some(REJECTED_ESTOP_ACTIVE));

    let pre = send_request(
        &sock,
        &SafetyPlaneRequest::PreDispatch {
            intent_digest: "deadbeef".into(),
            action: "Publish".into(),
            principal: "agent-1".into(),
        },
    );
    assert!(!pre.ok && !pre.allowed && pre.estop_active);
    assert!(pre.receipt.is_some());

    let _ = send_request(&sock, &SafetyPlaneRequest::Shutdown);
    let status = guard.0.wait().expect("wait for daemon");
    assert!(status.success());

    let records = verify_audit_log_file(&audit).expect("audit log must verify");
    assert!(records
        .iter()
        .any(|r| r.event == AuditEventKind::EStopTriggered));
    assert!(records
        .iter()
        .any(|r| r.event == AuditEventKind::PreDispatchCheck));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn daemon_fails_closed_when_audit_log_locked_or_unwritable() {
    let dir = unique_temp_dir("arkhe_gate_audit_lock");
    let sock = dir.join("safety.sock");
    let audit = dir.join("locked_audit.ndjson");
    let estop = dir.join("estop.signal");

    // Hold an exclusive OS lock on the audit log file before spawning daemon.
    let locked_file = OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(&audit)
        .expect("open lock holder");
    locked_file.try_lock().expect("acquire exclusive lock");

    let bin = env!("CARGO_BIN_EXE_safety_plane_daemon");
    let output = Command::new(bin)
        .arg("--socket")
        .arg(&sock)
        .arg("--audit-log")
        .arg(&audit)
        .arg("--estop-file")
        .arg(&estop)
        .output()
        .expect("run daemon against locked audit log");
    assert!(
        !output.status.success(),
        "daemon must fail closed when audit log is exclusively locked"
    );
    drop(locked_file);

    // Unwritable / non-existent parent directory must also fail closed.
    let bad_audit = dir.join("nonexistent_subdir").join("audit.ndjson");
    let output2 = Command::new(bin)
        .arg("--socket")
        .arg(&sock)
        .arg("--audit-log")
        .arg(&bad_audit)
        .arg("--estop-file")
        .arg(&estop)
        .output()
        .expect("run daemon against unwritable audit log");
    assert!(
        !output2.status.success(),
        "daemon must fail closed when audit log path cannot be opened"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn daemon_fails_closed_when_no_hardware_stop_sink_configured() {
    let dir = unique_temp_dir("arkhe_gate_missing_estop");
    let sock = dir.join("safety.sock");
    let audit = dir.join("audit.ndjson");

    let bin = env!("CARGO_BIN_EXE_safety_plane_daemon");
    let output = Command::new(bin)
        .arg("--socket")
        .arg(&sock)
        .arg("--audit-log")
        .arg(&audit)
        .output()
        .expect("run daemon without --estop-file or --estop-gpio");
    assert!(
        !output.status.success(),
        "daemon must fail closed when neither --estop-gpio nor --estop-file is provided"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--estop-gpio") && stderr.contains("--estop-file"),
        "expected fail-closed error mentioning --estop-gpio/--estop-file, got: {stderr}"
    );
    assert!(
        !sock.exists(),
        "daemon must not bind socket when E-stop sink is missing"
    );

    let _ = fs::remove_dir_all(&dir);
}
