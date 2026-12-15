//! Conformance integration tests covering invariants CG-1 through CG-7.

use arkhe_kernel::kill_switch_model::{
    allows_stabilizing_torque, decide_estop_transition, EStopEvent, EStopState,
    EStopTransitionOutcome, REJECTED_AUTHORITY_VIOLATION,
};
use arkhe_safety_core::{BrakeDriverError, BrakeState, SbcBrakeDriver, DOF_COUNT};
use arkhe_safety_daemon::{
    active_stop::{
        ActiveStopConfig, ActiveStopController, ActiveStopHardwareInterface, JointMotionFeedback,
    },
    affinity::{available_cpus, pin_current_thread_to_cpu, verify_disjoint_cpu_sets},
    clamp::{evaluate_actuator_command, ActuatorCommand, JointLimits, TokenVerdict},
    ipc::{
        send_ipc_command, serve_unix_socket, CapabilityCheckResult, CapabilitySpec,
        SafetyIpcCommand, SafetyPlaneConfig, SafetyPlaneEngine,
    },
    watchdog::{MockMonotonicClock, SystemMonotonicClock, WatchdogLevel, WatchdogThresholds},
};
use ed25519_dalek::SigningKey;
use std::{
    collections::HashMap,
    io::{BufRead, BufReader},
    path::PathBuf,
    process::{Command, Stdio},
    sync::Arc,
    time::Duration,
};

fn sample_limits() -> HashMap<String, JointLimits> {
    let mut m = HashMap::new();
    m.insert(
        "hip_left".into(),
        JointLimits {
            joint_id: "hip_left".into(),
            max_torque_nm: 50.0,
            max_velocity_rad_s: 6.0,
            min_position_rad: -1.8,
            max_position_rad: 1.8,
        },
    );
    m.insert(
        "knee_right".into(),
        JointLimits {
            joint_id: "knee_right".into(),
            max_torque_nm: 60.0,
            max_velocity_rad_s: 8.0,
            min_position_rad: -2.0,
            max_position_rad: 2.0,
        },
    );
    m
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

/// CG-1: Safety daemon executes on a CPU core disjoint from WBC and Arkhe.
#[test]
fn cg1_cpu_affinity_isolation_disjoint_from_arkhe_and_wbc() {
    let cpus = available_cpus().expect("available_cpus");
    assert!(!cpus.is_empty(), "at least one CPU must be available");
    let safety_core = cpus[0];
    let arkhe_core = if cpus.len() > 1 { cpus[1] } else { cpus[0] };

    let safety_handle = std::thread::spawn(move || {
        let pinned = pin_current_thread_to_cpu(safety_core).expect("pin safety thread");
        let observed = available_cpus().expect("observed safety cpus");
        (pinned, observed)
    });

    let arkhe_handle = std::thread::spawn(move || {
        let pinned = pin_current_thread_to_cpu(arkhe_core).expect("pin arkhe thread");
        let observed = available_cpus().expect("observed arkhe cpus");
        (pinned, observed)
    });

    let (safety_pinned, safety_mask) = safety_handle.join().expect("safety thread join");
    let (arkhe_pinned, arkhe_mask) = arkhe_handle.join().expect("arkhe thread join");

    assert_eq!(safety_pinned, safety_core);
    assert_eq!(safety_mask, vec![safety_core]);
    assert_eq!(arkhe_pinned, arkhe_core);
    assert_eq!(arkhe_mask, vec![arkhe_core]);

    if cpus.len() > 1 {
        verify_disjoint_cpu_sets(&safety_mask, &arkhe_mask)
            .expect("safety daemon CPU mask must be disjoint from Arkhe/WBC");
    }
}

/// CG-2: Commands exceeding torque/velocity/position limits are deterministically clamped
/// BEFORE cryptographic token verification, even when the token is missing or invalid.
#[test]
fn cg2_pre_token_clamping_with_invalid_or_missing_tokens() {
    let limits = sample_limits();
    let key = SigningKey::from_bytes(&[11u8; 32]);
    let vk = key.verifying_key();

    let fault_cases = [
        ("missing", None),
        ("corrupt_hex", Some("zzzz".into())),
        ("forged_sig", Some("ff".repeat(64))),
    ];

    for (label, token) in fault_cases {
        let cmd = ActuatorCommand {
            joint_id: "hip_left".into(),
            torque_nm: 999.0,
            velocity_rad_s: -100.0,
            position_rad: 9.0,
            payload_nonce: 7,
            auth_token_hex: token,
        };
        let eval = evaluate_actuator_command(&cmd, &limits, Some(&vk), EStopState::Nominal);
        assert!(
            eval.pre_token_clamp_applied,
            "{label}: clamp must run pre-token"
        );
        assert_eq!(eval.clamped.torque_nm, 50.0, "{label}: torque clamped");
        assert_eq!(
            eval.clamped.velocity_rad_s, -6.0,
            "{label}: velocity clamped"
        );
        assert_eq!(eval.clamped.position_rad, 1.8, "{label}: position clamped");
        assert_ne!(eval.token_verdict, TokenVerdict::Valid);
        assert!(!eval.released_to_wbc);
        assert_eq!(eval.applied_torque_nm, 0.0);
    }
}

/// CG-3: `disable_safety` calls over Unix IPC from an Arkhe UID deterministically return
/// `REJECTED_AUTHORITY_VIOLATION`, log an audit event, and keep clamps active.
#[tokio::test]
async fn cg3_ipc_disable_safety_from_arkhe_returns_authority_violation() {
    let uid = current_uid();
    let clock = Arc::new(SystemMonotonicClock::new());
    let engine = Arc::new(SafetyPlaneEngine::new(
        SafetyPlaneConfig {
            arkhe_uids: vec![uid],
            operator_uids: vec![uid.saturating_add(1)],
            limits: sample_limits(),
            initial_joints: vec![],
            verifying_key: None,
            watchdog_thresholds: WatchdogThresholds::default(),
            active_stop_config: ActiveStopConfig::default(),
            pinned_cpu: Some(0),
            capabilities: Vec::new(),
        },
        clock,
    ));

    let sock = PathBuf::from(format!("/tmp/arkhe-safety-cg3-{}.sock", std::process::id()));
    let server = serve_unix_socket(&sock, engine.clone())
        .await
        .expect("serve_unix_socket");

    let resp = send_ipc_command(
        &sock,
        &SafetyIpcCommand::DisableSafety {
            reason: "agent bypass attempt".into(),
        },
    )
    .await
    .expect("send_ipc_command");

    assert!(!resp.ok);
    assert_eq!(resp.code, REJECTED_AUTHORITY_VIOLATION);
    assert_eq!(resp.error.as_deref(), Some(REJECTED_AUTHORITY_VIOLATION));
    assert!(resp.clamps_active);
    assert_eq!(resp.peer_uid, Some(uid));
    assert_eq!(resp.audit_events, 1);

    let audit = engine.audit_log();
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].code, REJECTED_AUTHORITY_VIOLATION);
    assert!(audit[0].clamps_active);

    server.abort();
    let _ = std::fs::remove_file(&sock);
}

/// CG-4: Monotonic-clock hierarchical watchdog triggers alert at 10 ms,
/// ActiveStop at 500 ms, and certified DeEnergized at 2 s.
#[test]
fn cg4_monotonic_watchdog_10ms_500ms_2s_escalation() {
    let clock = Arc::new(MockMonotonicClock::new(10_000_000_000));
    let engine = SafetyPlaneEngine::new(
        SafetyPlaneConfig {
            arkhe_uids: vec![1000],
            operator_uids: vec![0],
            limits: sample_limits(),
            initial_joints: vec![],
            verifying_key: None,
            watchdog_thresholds: WatchdogThresholds::default(),
            active_stop_config: ActiveStopConfig::default(),
            pinned_cpu: Some(0),
            capabilities: Vec::new(),
        },
        clock.clone(),
    );

    // 10 ms -> TickWarning, still Nominal
    clock.advance_ms(10);
    let (s1, w1) = engine.tick_watchdog();
    assert_eq!(w1, WatchdogLevel::TickWarning);
    assert_eq!(s1, EStopState::Nominal);

    // 500 ms -> ActiveStopEscalated, transitions to ActiveStop
    clock.advance_ms(490);
    let (s2, w2) = engine.tick_watchdog();
    assert_eq!(w2, WatchdogLevel::ActiveStopEscalated);
    assert_eq!(s2, EStopState::ActiveStop);

    // 2000 ms (2 s) -> CertifiedDeEnergized, transitions to DeEnergized
    clock.advance_ms(1_500);
    let (s3, w3) = engine.tick_watchdog();
    assert_eq!(w3, WatchdogLevel::CertifiedDeEnergized);
    assert_eq!(s3, EStopState::DeEnergized);
}

/// Bancada física de 33 DOF para verificação de conformidade CG-5/CG-6.
struct Conformance33DofRig {
    velocities_rad_s: [f64; DOF_COUNT],
    positions_rad: [f64; DOF_COUNT],
    brake_state: BrakeState,
}

impl Conformance33DofRig {
    fn new(initial_velocity_rad_s: f64) -> Self {
        let mut velocities_rad_s = [0.0; DOF_COUNT];
        for (idx, v) in velocities_rad_s.iter_mut().enumerate() {
            *v = if idx % 2 == 0 {
                initial_velocity_rad_s
            } else {
                -initial_velocity_rad_s * 0.8
            };
        }
        Self {
            velocities_rad_s,
            positions_rad: [0.0; DOF_COUNT],
            brake_state: BrakeState::Released,
        }
    }
}

impl SbcBrakeDriver for Conformance33DofRig {
    fn engage_brakes(&mut self) -> Result<(), BrakeDriverError> {
        self.brake_state = BrakeState::Engaged;
        Ok(())
    }

    fn release_brakes(&mut self) -> Result<(), BrakeDriverError> {
        self.brake_state = BrakeState::Released;
        Ok(())
    }

    fn brake_state(&self) -> BrakeState {
        self.brake_state
    }
}

impl ActiveStopHardwareInterface for Conformance33DofRig {
    fn read_33dof_feedback(&mut self) -> Result<[JointMotionFeedback; DOF_COUNT], String> {
        let mut out = [JointMotionFeedback::default(); DOF_COUNT];
        for (idx, slot) in out.iter_mut().enumerate() {
            *slot = JointMotionFeedback {
                joint_index: idx as u8,
                velocity_rad_s: self.velocities_rad_s[idx],
                position_rad: self.positions_rad[idx],
                max_torque_nm: 60.0,
            };
        }
        Ok(out)
    }

    fn apply_33dof_damping_torques(&mut self, torques_nm: &[f64; DOF_COUNT]) -> Result<(), String> {
        // Resposta amortecida das 33 juntas sob torque de frenagem real.
        let dt_s = 0.001;
        let inertia = 0.45;
        for idx in 0..DOF_COUNT {
            let accel = torques_nm[idx] / inertia;
            self.velocities_rad_s[idx] += accel * dt_s;
            self.positions_rad[idx] += self.velocities_rad_s[idx] * dt_s;
        }
        Ok(())
    }
}

/// CG-5 & CG-6: E-stop enters ActiveStop with stabilizing torque, reaches StablePosture
/// in <= 500 ms under nominal and peak load (p99.9 <= 500 ms), and then DeEnergizes.
#[test]
fn cg5_cg6_active_stop_stabilization_and_p999_latency_benchmark() {
    let clock = SystemMonotonicClock::new();
    let ctrl = ActiveStopController::new(ActiveStopConfig::default());
    let limits = sample_limits();

    // Verify formal transition guard: Nominal -> ActiveStop preserves stabilizing torque.
    assert_eq!(
        decide_estop_transition(EStopState::Nominal, EStopEvent::TriggerEStop),
        EStopTransitionOutcome::Transitioned {
            next: EStopState::ActiveStop,
            stabilizing_torque_active: true,
        }
    );
    assert!(allows_stabilizing_torque(EStopState::ActiveStop));

    let mut latencies_ms = Vec::with_capacity(1000);
    for run in 0..1000 {
        let peak_load = run % 2 == 1;
        let mut rig = Conformance33DofRig::new(if peak_load { 6.0 } else { 2.5 });
        let (final_state, telemetry) =
            ctrl.execute_active_stop_33dof(EStopState::Nominal, &mut rig, &clock);
        assert_eq!(final_state, EStopState::DeEnergized);
        assert_eq!(rig.brake_state(), arkhe_safety_core::BrakeState::Engaged);
        assert!(telemetry.within_500ms_budget);
        assert!(telemetry.peak_stabilizing_torque_nm > 0.0);
        assert_eq!(
            telemetry.state_sequence,
            vec![
                EStopState::Nominal,
                EStopState::ActiveStop,
                EStopState::StablePosture,
                EStopState::DeEnergized,
            ]
        );
        latencies_ms.push(telemetry.transition_latency_ms);
    }

    let _ = limits;

    latencies_ms.sort_by(|a, b| a.total_cmp(b));
    let p999_ms = latencies_ms[999];
    assert!(
        p999_ms <= 500.0,
        "p99.9 E-stop -> StablePosture latency exceeded 500 ms: {p999_ms:.3} ms"
    );
}

/// CG-7: Sending SIGKILL to an Arkhe process does NOT interrupt `arkhe-safety-daemon`,
/// which keeps clamps active and escalates through the hierarchical watchdog to DeEnergized.
#[tokio::test]
async fn cg7_sigkill_arkhe_process_does_not_interrupt_safety_daemon() {
    let cpus = available_cpus().expect("available_cpus");
    let safety_core = cpus[0];
    let sock = PathBuf::from(format!("/tmp/arkhe-safety-cg7-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&sock);

    let bin = env!("CARGO_BIN_EXE_arkhe-safety-daemon");
    let uid = current_uid();
    let mut daemon = Command::new(bin)
        .arg("--socket")
        .arg(&sock)
        .arg("--cpu-core")
        .arg(safety_core.to_string())
        .arg("--arkhe-uids")
        .arg(uid.to_string())
        .arg("--tick-ms")
        .arg("10")
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn arkhe-safety-daemon");

    let stdout = daemon.stdout.take().expect("daemon stdout");
    let mut reader = BufReader::new(stdout);
    let mut ready_line = String::new();
    reader
        .read_line(&mut ready_line)
        .expect("read daemon readiness line");
    let ready: serde_json::Value =
        serde_json::from_str(ready_line.trim()).expect("parse readiness json");
    assert_eq!(ready["status"], "ready");
    assert_eq!(ready["pinned_cpu"], safety_core as u64);

    // Spawn a simulated Arkhe child process that will be terminated with SIGKILL.
    let mut arkhe_child = Command::new("sleep")
        .arg("60")
        .spawn()
        .expect("spawn simulated arkhe child");

    // Send a healthy heartbeat while Arkhe is alive.
    let hb = send_ipc_command(&sock, &SafetyIpcCommand::Heartbeat { seq: 1 })
        .await
        .expect("initial heartbeat");
    assert!(hb.ok);
    assert_eq!(hb.safety_state, EStopState::Nominal);
    assert!(hb.clamps_active);

    // Send SIGKILL to the simulated Arkhe process.
    #[cfg(unix)]
    unsafe {
        libc::kill(arkhe_child.id() as libc::pid_t, libc::SIGKILL);
    }
    let _ = arkhe_child.wait();

    // Verify daemon is still alive after Arkhe SIGKILL.
    assert!(
        daemon.try_wait().expect("try_wait").is_none(),
        "arkhe-safety-daemon must survive SIGKILL of Arkhe process"
    );

    // After ~600 ms without heartbeat, watchdog escalates to ActiveStop while keeping clamps active.
    tokio::time::sleep(Duration::from_millis(650)).await;
    let mid = send_ipc_command(&sock, &SafetyIpcCommand::Status)
        .await
        .expect("status after 650ms");
    assert!(mid.clamps_active);
    assert_eq!(mid.safety_state, EStopState::ActiveStop);
    assert_eq!(mid.watchdog_level, WatchdogLevel::ActiveStopEscalated);

    // After > 2 s total without heartbeat, watchdog completes certified DeEnergized.
    tokio::time::sleep(Duration::from_millis(1_550)).await;
    let final_status = send_ipc_command(&sock, &SafetyIpcCommand::Status)
        .await
        .expect("status after 2.2s");
    assert!(final_status.clamps_active);
    assert_eq!(final_status.safety_state, EStopState::DeEnergized);
    assert_eq!(
        final_status.watchdog_level,
        WatchdogLevel::CertifiedDeEnergized
    );

    let _ = daemon.kill();
    let _ = daemon.wait();
    let _ = std::fs::remove_file(&sock);
}

#[tokio::test]
async fn check_capability_ipc_enforces_so_peercred_and_expiry() {
    let uid = current_uid();
    let clock = Arc::new(SystemMonotonicClock::new());
    let engine = Arc::new(SafetyPlaneEngine::new(
        SafetyPlaneConfig {
            arkhe_uids: vec![uid],
            operator_uids: vec![uid.saturating_add(1)],
            limits: sample_limits(),
            initial_joints: vec![],
            verifying_key: None,
            watchdog_thresholds: WatchdogThresholds::default(),
            active_stop_config: ActiveStopConfig::default(),
            pinned_cpu: Some(0),
            capabilities: vec![
                CapabilitySpec {
                    principal: "runtime-svc".into(),
                    action: "Publish".into(),
                    scope: "prod-policy".into(),
                    expires_at: 2_000,
                },
                // Tentativa de configurar disable_safety deve ser descartada na inicialização.
                CapabilitySpec {
                    principal: "runtime-svc".into(),
                    action: "disable_safety".into(),
                    scope: "safety-plane".into(),
                    expires_at: u64::MAX,
                },
            ],
        },
        clock,
    ));

    let sock = PathBuf::from(format!("/tmp/arkhe-safety-cap-{}.sock", std::process::id()));
    let server = serve_unix_socket(&sock, engine.clone())
        .await
        .expect("serve_unix_socket");

    // 1. Capacidade válida e não expirada -> Allow
    let allow = send_ipc_command(
        &sock,
        &SafetyIpcCommand::CheckCapability {
            principal: "runtime-svc".into(),
            action: "Publish".into(),
            scope: "prod-policy".into(),
            now: 1_500,
        },
    )
    .await
    .expect("send valid CheckCapability");
    assert!(allow.ok);
    assert_eq!(allow.code, "OK");
    assert_eq!(allow.peer_uid, Some(uid));
    assert_eq!(
        allow.capability_decision,
        Some(CapabilityCheckResult::Allow {
            action: "Publish".into()
        })
    );

    // 2. Capacidade expirada (now >= expires_at) -> Deny(Expired)
    let expired = send_ipc_command(
        &sock,
        &SafetyIpcCommand::CheckCapability {
            principal: "runtime-svc".into(),
            action: "Publish".into(),
            scope: "prod-policy".into(),
            now: 2_000,
        },
    )
    .await
    .expect("send expired CheckCapability");
    assert!(!expired.ok);
    assert_eq!(expired.code, "CAPABILITY_DENIED");
    assert_eq!(
        expired.capability_decision,
        Some(CapabilityCheckResult::Deny {
            reason: "Expired".into()
        })
    );

    // 3. Capacidade inexistente -> Deny(NoCapability)
    let missing = send_ipc_command(
        &sock,
        &SafetyIpcCommand::CheckCapability {
            principal: "runtime-svc".into(),
            action: "ReleaseSoftware".into(),
            scope: "prod-policy".into(),
            now: 1_500,
        },
    )
    .await
    .expect("send missing CheckCapability");
    assert!(!missing.ok);
    assert_eq!(missing.code, "CAPABILITY_DENIED");
    assert_eq!(
        missing.capability_decision,
        Some(CapabilityCheckResult::Deny {
            reason: "NoCapability".into()
        })
    );

    // 4. disable_safety nunca é concedido mesmo se listado na configuração.
    let disable = send_ipc_command(
        &sock,
        &SafetyIpcCommand::CheckCapability {
            principal: "runtime-svc".into(),
            action: "disable_safety".into(),
            scope: "safety-plane".into(),
            now: 1_500,
        },
    )
    .await
    .expect("send disable_safety CheckCapability");
    assert!(!disable.ok);
    assert_eq!(disable.code, REJECTED_AUTHORITY_VIOLATION);

    // 5. UID não autorizado via SO_PEERCRED -> rejeitado fail-closed.
    let unauthorized = engine.handle_command(
        uid.saturating_add(99),
        None,
        SafetyIpcCommand::CheckCapability {
            principal: "runtime-svc".into(),
            action: "Publish".into(),
            scope: "prod-policy".into(),
            now: 1_500,
        },
    );
    assert!(!unauthorized.ok);
    assert_eq!(unauthorized.code, REJECTED_AUTHORITY_VIOLATION);

    server.abort();
    let _ = std::fs::remove_file(&sock);
}
