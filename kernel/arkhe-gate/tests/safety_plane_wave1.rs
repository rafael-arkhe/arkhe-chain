use arkhe_gate::{
    SafetyCommand, SafetyDecision, SafetyLimits, SafetyPlane, SafetyRejection, WatchdogStage,
    REJECTED_AUTHORITY_VIOLATION,
};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn cg3_safety_plane_rejects_disable_and_limit_modification_with_authority_violation() {
    let mut plane = SafetyPlane::new(SafetyLimits::default());

    let disable_decision = plane.evaluate_command(SafetyCommand::DisableSafetyPlane, 0);
    assert_eq!(
        disable_decision,
        SafetyDecision::Rejected {
            code: REJECTED_AUTHORITY_VIOLATION,
            reason: SafetyRejection::RejectedAuthorityViolation,
        }
    );

    let modify_decision = plane.evaluate_command(
        SafetyCommand::ModifyLimits {
            max_torque_nm: 999.0,
        },
        0,
    );
    assert_eq!(
        modify_decision,
        SafetyDecision::Rejected {
            code: REJECTED_AUTHORITY_VIOLATION,
            reason: SafetyRejection::RejectedAuthorityViolation,
        }
    );

    assert_eq!(plane.authority_violations(), 2);
    assert_eq!(plane.limits().max_torque_nm(), 60.0);

    // Clamps remain enforced after rejected authority escalation attempts.
    let clamped = plane.evaluate_command(
        SafetyCommand::Actuate {
            torque_nm: 250.0,
            velocity_radps: 20.0,
            position_rad: 5.0,
        },
        0,
    );
    assert_eq!(
        clamped,
        SafetyDecision::Clamped {
            torque_nm: 60.0,
            velocity_radps: 6.0,
            position_rad: 2.5,
            stage: WatchdogStage::Nominal,
        }
    );
}

#[test]
fn cg7_independent_safety_plane_process_enforces_clamps_and_watchdog_after_arkhe_disconnect() {
    let bin = env!("CARGO_BIN_EXE_safety_plane_daemon");
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let status_path = std::env::temp_dir().join(format!("arkhe_safety_plane_{unique}.status"));

    let mut child = Command::new(bin)
        .arg("--status-file")
        .arg(&status_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn independent safety_plane_daemon process");

    assert_ne!(
        child.id(),
        std::process::id(),
        "safety plane must run in an independent OS process (CG-7)"
    );

    let mut stdin = child.stdin.take().expect("daemon stdin");
    let stdout = child.stdout.take().expect("daemon stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();

    writeln!(stdin, "DISABLE").unwrap();
    stdin.flush().unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "REJECTED code=REJECTED_AUTHORITY_VIOLATION");

    writeln!(stdin, "ACTUATE 180.0 12.0 4.0 0").unwrap();
    stdin.flush().unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    assert_eq!(
        line.trim(),
        "CLAMPED torque=60.000 vel=6.000 pos=2.500 stage=NOMINAL"
    );

    // Simulate abrupt Arkhe process disconnect by dropping stdin.
    drop(stdin);

    let exit_status = child.wait().expect("wait for independent daemon");
    assert!(exit_status.success());

    let status_text = fs::read_to_string(&status_path).expect("read daemon autonomous status");
    let _ = fs::remove_file(&status_path);

    assert!(status_text.contains("autonomous_active_stop=ACTIVE_STOP"));
    assert!(status_text.contains("autonomous_final_stage=DE_ENERGIZED"));
    assert!(status_text.contains("clamped_zero=true"));
    assert!(status_text.contains("authority_violations=1"));
}
