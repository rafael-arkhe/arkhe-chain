//! Conformance integration tests covering invariants CG-1 through CG-7.

mod common;

use arkhe_kernel::kill_switch_model::{
    allows_stabilizing_torque, decide_estop_transition, EStopEvent, EStopState,
    EStopTransitionOutcome, REJECTED_AUTHORITY_VIOLATION,
};
use arkhe_safety_daemon::{
    active_stop::{ActiveStopConfig, ActiveStopController, ActiveStopError},
    affinity::{available_cpus, pin_current_thread_to_cpu, verify_disjoint_cpu_sets},
    audit::{AuditJournalHandle, DEFAULT_AUDIT_QUEUE_CAPACITY},
    clamp::{evaluate_actuator_command, ActuatorCommand, JointLimits, TokenVerdict},
    hardware::EtherCatHardwareEStopAdapter,
    ipc::{
        send_ipc_command, serve_unix_socket, CapabilityCheckResult, CapabilitySpec,
        SafetyIpcCommand, SafetyPlaneConfig, SafetyPlaneEngine,
    },
    watchdog::{
        MockMonotonicClock, MonotonicClock, SystemMonotonicClock, WatchdogLevel, WatchdogThresholds,
    },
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

fn spawn_test_audit_journal(
    tag: &str,
    seed: u8,
) -> (
    SigningKey,
    AuditJournalHandle,
    std::thread::JoinHandle<()>,
    PathBuf,
) {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-safety-conf-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let key = SigningKey::from_bytes(&[seed; 32]);
    let (journal, handle) = AuditJournalHandle::spawn(
        dir.join("audit.ndjson"),
        key.clone(),
        DEFAULT_AUDIT_QUEUE_CAPACITY,
    )
    .expect("spawn audit journal");
    (key, journal, handle, dir)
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
    let (key, journal, _writer, dir) = spawn_test_audit_journal("cg3", 0x31);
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
                pinned_cpu: Some(0),
                capabilities: Vec::new(),
            },
            clock,
            key,
            journal,
        )
        .expect("SafetyPlaneEngine::new"),
    );

    let sock = PathBuf::from(format!("/tmp/arkhe-safety-cg3-{}.sock", std::process::id()));
    let server = serve_unix_socket(&sock, engine.clone())
        .await
        .expect("serve_unix_socket");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&sock)
            .expect("socket metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "socket Unix deve exigir permissões 0o600");
    }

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
    let _ = std::fs::remove_dir_all(&dir);
}

/// CG-4: Monotonic-clock hierarchical watchdog triggers alert at 10 ms,
/// ActiveStop at 500 ms, and certified DeEnergized at 2 s.
#[test]
fn cg4_monotonic_watchdog_10ms_500ms_2s_escalation() {
    let clock = Arc::new(MockMonotonicClock::new(10_000_000_000));
    let (key, journal, _writer, dir) = spawn_test_audit_journal("cg4", 0x32);
    let engine = common::build_test_engine(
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
        key,
        journal,
    )
    .expect("SafetyPlaneEngine::new");
    let _dir_cleanup = dir;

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

struct ClockedPlcBridge<'a, C: MonotonicClock> {
    inner: arkhe_ethercat_types::barrier::SimulatedFsoePlcBridge,
    plc_key: [u8; 32],
    clock: &'a C,
}

impl<C: MonotonicClock> arkhe_safety_core::FsoePlcBridge for ClockedPlcBridge<'_, C> {
    fn send_safety_command(
        &self,
        command: arkhe_safety_core::FsoeCommand,
        reason_code: u16,
    ) -> Result<arkhe_safety_core::FsoeAck, arkhe_safety_core::FsoeBridgeError> {
        self.inner.send_safety_command(command, reason_code)
    }

    fn poll_fsoe_frame(
        &self,
    ) -> Result<arkhe_safety_core::FsoeSafetyFrame, arkhe_safety_core::FsoeBridgeError> {
        let mut frame = self.inner.poll_fsoe_frame()?;
        let now_us = self.clock.now_ns() / 1_000;
        frame.plc_timestamp_us = now_us;
        for j in &mut frame.joints {
            j.sample_timestamp_us = now_us;
        }
        frame.authenticate_in_place(&self.plc_key);
        Ok(frame)
    }

    fn last_plc_ack(&self) -> Option<arkhe_safety_core::FsoeAck> {
        self.inner.last_plc_ack()
    }

    fn is_sto_confirmed(&self) -> bool {
        self.inner.is_sto_confirmed()
    }

    fn is_quick_stop_confirmed(&self) -> bool {
        self.inner.is_quick_stop_confirmed()
    }

    fn hardware_estop_state(&self) -> arkhe_safety_core::HardwareEStopState {
        self.inner.hardware_estop_state()
    }

    fn sbc_brake_state(&self) -> arkhe_safety_core::SbcBrakeState {
        self.inner.sbc_brake_state()
    }

    fn request_operator_reset(
        &self,
    ) -> Result<arkhe_safety_core::FsoeAck, arkhe_safety_core::FsoeBridgeError> {
        self.inner.request_operator_reset()
    }
}

fn build_active_stop_bridge<C: MonotonicClock>(
    plc_key: [u8; 32],
    clock: &C,
    peak_load: bool,
) -> ClockedPlcBridge<'_, C> {
    let now_us = clock.now_ns() / 1_000;
    let inner = arkhe_ethercat_types::barrier::SimulatedFsoePlcBridge::new(plc_key, now_us);
    inner.update_frame_with(true, |frame| {
        frame.sbc_brake = arkhe_safety_core::SbcBrakeState::Engaged;
        for j in &mut frame.joints {
            j.velocity_radps = 0.02;
            let tau = if peak_load { 38.0 } else { 15.0 };
            j.primary.torque_nm = tau;
            j.secondary.torque_nm = tau + 0.1;
        }
    });
    ClockedPlcBridge {
        inner,
        plc_key,
        clock,
    }
}

/// CG-5 & CG-6 (funcional determinístico): E-stop entra em `ActiveStop` com torque estabilizador,
/// atinge `StablePosture` dentro do orçamento de 500 ms sob carga nominal e de pico ao longo de
/// 1000 ciclos determinísticos sob `MockMonotonicClock`, e certifica `DeEnergized`.
#[test]
fn cg5_cg6_active_stop_stabilization_deterministic_1000_cycles() {
    let clock = MockMonotonicClock::new(10_000_000_000);
    let ctrl = ActiveStopController::new(ActiveStopConfig::default());

    // Verify formal transition guard: Nominal -> ActiveStop preserves stabilizing torque.
    assert_eq!(
        decide_estop_transition(EStopState::Nominal, EStopEvent::TriggerEStop),
        EStopTransitionOutcome::Transitioned {
            next: EStopState::ActiveStop,
            stabilizing_torque_active: true,
        }
    );
    assert!(allows_stabilizing_torque(EStopState::ActiveStop));

    let plc_key = [0x42u8; 32];
    let safety_layer = arkhe_safety_core::SafetyLayer::with_uniform_limits(
        arkhe_safety_core::SafetyLimits::default(),
        plc_key,
    );

    for run in 0..1000 {
        let peak_load = run % 2 == 1;
        clock.advance_ms(1);
        let bridge = build_active_stop_bridge(plc_key, &clock, peak_load);
        let (final_state, telemetry) = ctrl
            .monitor_active_stop(EStopState::Nominal, &bridge, &safety_layer, &clock)
            .expect("parada ativa determinística deve retornar Ok");
        assert_eq!(final_state, EStopState::DeEnergized);
        assert!(telemetry.within_500ms_budget);
        assert!(telemetry.sbc_brake_engaged);
        assert_eq!(telemetry.monitored_joints, arkhe_safety_core::DOF_COUNT);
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
        assert!(
            telemetry.transition_latency_ms <= 500.0,
            "latência determinística excedeu orçamento de 500 ms: {:.3} ms",
            telemetry.transition_latency_ms
        );
    }
}

/// CG-5 & CG-6 (benchmark p99.9 isolado): mede a latência real de `E-stop -> StablePosture`
/// sobre `SystemMonotonicClock` em 1000 amostras válidas (`p99.9 <= 500 ms`), com tolerância
/// explícita e limitada a preempção do escalonador de SO fora da janela de medição
/// (`StaleSampleToctou` entre `poll_fsoe_frame` e `verify_active_stop_frame_strict`).
#[test]
fn cg5_cg6_active_stop_p999_latency_benchmark() {
    const TARGET_SAMPLES: usize = 1000;
    const MAX_PREEMPTION_RETRIES: usize = 50;

    let clock = SystemMonotonicClock::new();
    let ctrl = ActiveStopController::new(ActiveStopConfig::default());
    let plc_key = [0x42u8; 32];
    let safety_layer = arkhe_safety_core::SafetyLayer::with_uniform_limits(
        arkhe_safety_core::SafetyLimits::default(),
        plc_key,
    );

    let mut latencies_ms = Vec::with_capacity(TARGET_SAMPLES);
    let mut preempted_retries = 0usize;
    while latencies_ms.len() < TARGET_SAMPLES {
        let peak_load = latencies_ms.len() % 2 == 1;
        let bridge = build_active_stop_bridge(plc_key, &clock, peak_load);
        match ctrl.monitor_active_stop(EStopState::Nominal, &bridge, &safety_layer, &clock) {
            Ok((final_state, telemetry)) => {
                assert_eq!(final_state, EStopState::DeEnergized);
                latencies_ms.push(telemetry.transition_latency_ms);
            }
            Err(ActiveStopError::SafetyLayerRejected {
                error: arkhe_safety_core::SafetyVerifyError::StaleSampleToctou { .. },
            }) => {
                preempted_retries += 1;
                assert!(
                    preempted_retries <= MAX_PREEMPTION_RETRIES,
                    "excesso de preempções de SO durante benchmark p99.9 ({preempted_retries} > {MAX_PREEMPTION_RETRIES})"
                );
            }
            Err(err) => panic!(
                "parada ativa nominal falhou com erro inesperado no benchmark p99.9: {err:?}"
            ),
        }
    }

    latencies_ms.sort_by(|a, b| a.total_cmp(b));
    let p999_idx = ((latencies_ms.len() as f64) * 0.999).ceil() as usize - 1;
    let p999_ms = latencies_ms[p999_idx];
    assert!(
        p999_ms <= 500.0,
        "p99.9 E-stop -> StablePosture latency exceeded 500 ms: {p999_ms:.3} ms (preempted_retries={preempted_retries})"
    );
}

/// CG-5 & CG-6 (fail-closed): `monitor_active_stop` NUNCA silencia falhas FSoE/STO,
/// frames não autenticados/expirados, divergência/falha SBC ou telemetria não finita.
#[test]
fn cg5_cg6_active_stop_fails_closed_with_typed_errors_on_plc_fault_or_divergence() {
    use arkhe_ethercat_types::barrier::SimulatedFsoePlcBridge;
    use arkhe_safety_core::{
        FsoeAck, FsoeBridgeError, FsoeCommand, FsoePlcBridge, FsoeSafetyFrame, HardwareEStopState,
        SafetyLayer, SafetyLimits, SafetyVerifyError, SbcBrakeState, MAX_SAMPLE_AGE_US,
    };

    struct StoRejectingBridge {
        inner: SimulatedFsoePlcBridge,
    }

    impl FsoePlcBridge for StoRejectingBridge {
        fn send_safety_command(
            &self,
            command: FsoeCommand,
            reason_code: u16,
        ) -> Result<FsoeAck, FsoeBridgeError> {
            let mut ack = self.inner.send_safety_command(command, reason_code)?;
            if command == FsoeCommand::SafeTorqueOff {
                ack.confirmed = false;
            }
            Ok(ack)
        }

        fn poll_fsoe_frame(&self) -> Result<FsoeSafetyFrame, FsoeBridgeError> {
            self.inner.poll_fsoe_frame()
        }

        fn last_plc_ack(&self) -> Option<FsoeAck> {
            self.inner.last_plc_ack()
        }

        fn is_sto_confirmed(&self) -> bool {
            self.inner.is_sto_confirmed()
        }

        fn is_quick_stop_confirmed(&self) -> bool {
            self.inner.is_quick_stop_confirmed()
        }

        fn hardware_estop_state(&self) -> HardwareEStopState {
            self.inner.hardware_estop_state()
        }

        fn sbc_brake_state(&self) -> SbcBrakeState {
            self.inner.sbc_brake_state()
        }

        fn request_operator_reset(&self) -> Result<FsoeAck, FsoeBridgeError> {
            self.inner.request_operator_reset()
        }
    }

    let plc_key = [0x5Au8; 32];
    let now_us = 250_000u64;
    let clock = MockMonotonicClock::new(now_us * 1_000);
    let ctrl = ActiveStopController::new(ActiveStopConfig::default());
    let safety_layer = SafetyLayer::with_uniform_limits(SafetyLimits::default(), plc_key);

    // 1a. Frame FSoE não autenticado (MAC adulterado / sem reautenticação) -> UnauthenticatedFrame.
    let unauth_bridge = SimulatedFsoePlcBridge::new(plc_key, now_us);
    unauth_bridge.update_frame_with(false, |frame| {
        frame.sbc_brake = SbcBrakeState::Engaged;
        frame.plc_mac[0] ^= 0xAA;
    });
    assert!(matches!(
        ctrl.monitor_active_stop(EStopState::Nominal, &unauth_bridge, &safety_layer, &clock),
        Err(ActiveStopError::UnauthenticatedFrame)
    ));

    // 1b. Frame FSoE com timestamp expirado (> MAX_SAMPLE_AGE_US) -> SafetyLayerRejected(StaleSampleToctou).
    let stale_bridge = SimulatedFsoePlcBridge::new(plc_key, now_us - MAX_SAMPLE_AGE_US - 1);
    stale_bridge.update_frame_with(true, |frame| {
        frame.sbc_brake = SbcBrakeState::Engaged;
    });
    assert!(matches!(
        ctrl.monitor_active_stop(EStopState::Nominal, &stale_bridge, &safety_layer, &clock),
        Err(ActiveStopError::SafetyLayerRejected {
            error: SafetyVerifyError::StaleSampleToctou { .. }
        })
    ));

    // 2. Divergência SBC: frame reporta Released enquanto a ponte reporta Engaged após QuickStop -> SbcMismatch.
    let mismatch_bridge = SimulatedFsoePlcBridge::new(plc_key, now_us);
    mismatch_bridge.update_frame_with(true, |frame| {
        frame.sbc_brake = SbcBrakeState::Released;
        for j in &mut frame.joints {
            j.velocity_radps = 0.01;
        }
    });
    assert!(matches!(
        ctrl.monitor_active_stop(EStopState::Nominal, &mismatch_bridge, &safety_layer, &clock),
        Err(ActiveStopError::SbcMismatch {
            frame: SbcBrakeState::Released,
            bridge: SbcBrakeState::Engaged,
        })
    ));

    // 2b. Falha física SBC no frame -> SbcMismatch.
    let fault_sbc_bridge = SimulatedFsoePlcBridge::new(plc_key, now_us);
    fault_sbc_bridge.update_frame_with(true, |frame| {
        frame.sbc_brake = SbcBrakeState::Fault;
    });
    assert!(matches!(
        ctrl.monitor_active_stop(
            EStopState::Nominal,
            &fault_sbc_bridge,
            &safety_layer,
            &clock
        ),
        Err(ActiveStopError::SbcMismatch {
            frame: SbcBrakeState::Fault,
            ..
        })
    ));

    // 3. Telemetria não finita (NaN em velocidade e Infinity em torque) -> NonFiniteTelemetry.
    let nan_vel_bridge = SimulatedFsoePlcBridge::new(plc_key, now_us);
    nan_vel_bridge.update_frame_with(true, |frame| {
        frame.sbc_brake = SbcBrakeState::Engaged;
        frame.joints[2].velocity_radps = f64::NAN;
    });
    assert!(matches!(
        ctrl.monitor_active_stop(EStopState::Nominal, &nan_vel_bridge, &safety_layer, &clock),
        Err(ActiveStopError::NonFiniteTelemetry { joint_index: 2 })
    ));

    let inf_torque_bridge = SimulatedFsoePlcBridge::new(plc_key, now_us);
    inf_torque_bridge.update_frame_with(true, |frame| {
        frame.sbc_brake = SbcBrakeState::Engaged;
        frame.joints[5].primary.torque_nm = f64::INFINITY;
    });
    assert!(matches!(
        ctrl.monitor_active_stop(
            EStopState::Nominal,
            &inf_torque_bridge,
            &safety_layer,
            &clock
        ),
        Err(ActiveStopError::NonFiniteTelemetry { joint_index: 5 })
    ));

    // 4. Falha de confirmação ACK em QuickStop -> CommandAckFailed.
    let reject_ack_bridge = SimulatedFsoePlcBridge::new(plc_key, now_us);
    reject_ack_bridge.set_reject_acks(true);
    assert!(matches!(
        ctrl.monitor_active_stop(
            EStopState::Nominal,
            &reject_ack_bridge,
            &safety_layer,
            &clock
        ),
        Err(ActiveStopError::CommandAckFailed {
            command: FsoeCommand::QuickStop,
            ..
        })
    ));

    // 4b. Falha de confirmação ACK em SafeTorqueOff após estabilização -> CommandAckFailed.
    let inner_settled = SimulatedFsoePlcBridge::new(plc_key, now_us);
    inner_settled.update_frame_with(true, |frame| {
        frame.sbc_brake = SbcBrakeState::Engaged;
        for j in &mut frame.joints {
            j.velocity_radps = 0.01;
            j.primary.torque_nm = 10.0;
            j.secondary.torque_nm = 10.1;
        }
    });
    let sto_reject_bridge = StoRejectingBridge {
        inner: inner_settled,
    };
    assert!(matches!(
        ctrl.monitor_active_stop(
            EStopState::Nominal,
            &sto_reject_bridge,
            &safety_layer,
            &clock
        ),
        Err(ActiveStopError::CommandAckFailed {
            command: FsoeCommand::SafeTorqueOff,
            ..
        })
    ));
}

/// IPC `TriggerEStop` deve usar o `SafetyLayer` do `HardwareEStopDriver` (sem chave hardcoded)
/// e emitir código de auditoria explícito quando `monitor_active_stop` retornar `Err`.
#[test]
fn cg5_cg6_ipc_trigger_estop_emits_explicit_audit_code_on_active_stop_error() {
    use arkhe_ethercat_types::barrier::SimulatedFsoePlcBridge;
    use arkhe_safety_core::{SafetyLayer, SafetyLimits, SbcBrakeState};

    let uid = current_uid();
    let now_us = 10_000u64;
    let clock = Arc::new(MockMonotonicClock::new(now_us * 1_000));
    let (key, journal, _writer, dir) = spawn_test_audit_journal("cg5-ipc-err", 0x61);

    // Assina o frame com a antiga chave hardcoded [0x42; 32] enquanto o driver usa [0xC3; 32]
    // para provar que `ipc.rs` consome o SafetyLayer do driver e rejeita a chave antiga.
    let forged_key = [0x42u8; 32];
    let custom_plc_key = [0xC3u8; 32];
    let bridge = Arc::new(SimulatedFsoePlcBridge::new(forged_key, now_us));
    bridge.update_frame_with(true, |frame| {
        frame.sbc_brake = SbcBrakeState::Engaged;
        for j in &mut frame.joints {
            j.velocity_radps = 0.01;
            j.primary.torque_nm = 10.0;
            j.secondary.torque_nm = 10.1;
        }
    });
    let layer = SafetyLayer::with_uniform_limits(SafetyLimits::default(), custom_plc_key);
    let driver = Arc::new(EtherCatHardwareEStopAdapter::with_fsoe_bridge(
        bridge, layer,
    ));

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
            capabilities: Vec::new(),
        },
        clock,
        key,
        journal,
    )
    .expect("SafetyPlaneEngine::new")
    .with_hardware_driver(driver);

    let resp = engine.handle_command(
        uid,
        None,
        SafetyIpcCommand::TriggerEStop {
            reason: "tampered_plc_frame_drill".into(),
        },
    );

    assert!(!resp.ok, "TriggerEStop deve retornar ok=false em erro FSoE");
    assert_eq!(
        resp.code,
        ActiveStopError::UnauthenticatedFrame.audit_code()
    );
    assert_eq!(resp.safety_state, EStopState::ActiveStop);
    assert!(resp.error.is_some());

    let audit = engine.audit_log();
    assert_eq!(audit.len(), 1);
    assert_eq!(
        audit[0].code,
        ActiveStopError::UnauthenticatedFrame.audit_code()
    );
    assert_eq!(audit[0].safety_state, EStopState::ActiveStop);
    assert!(audit[0].clamps_active);

    let _ = std::fs::remove_dir_all(&dir);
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
    let audit_log = PathBuf::from(format!(
        "/tmp/arkhe-safety-cg7-{}-audit.ndjson",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&audit_log);
    let signing_key_hex = hex::encode([0x47u8; 32]);
    let mut daemon = Command::new(bin)
        .arg("--socket")
        .arg(&sock)
        .arg("--cpu-core")
        .arg(safety_core.to_string())
        .arg("--arkhe-uids")
        .arg(uid.to_string())
        .arg("--audit-log")
        .arg(&audit_log)
        .arg("--audit-signing-key-hex")
        .arg(&signing_key_hex)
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
    let hb = send_ipc_command(
        &sock,
        &SafetyIpcCommand::Heartbeat {
            seq: 1,
            onchain_update: None,
        },
    )
    .await
    .expect("initial heartbeat");
    assert!(hb.ok);
    if cfg!(feature = "sim-test-only") {
        assert_eq!(hb.safety_state, EStopState::Nominal);
    } else {
        // Sem `sim-test-only`, o binário de produção usa `FailClosedFsoePlcBridge`:
        // antes do primeiro tick de 10 ms o estado é `Nominal`; após o tick, falha fechado em `ActiveStop`.
        assert!(
            matches!(
                hb.safety_state,
                EStopState::Nominal | EStopState::ActiveStop
            ),
            "unexpected initial state without sim-test-only: {:?}",
            hb.safety_state
        );
    }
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
    let _ = std::fs::remove_file(&audit_log);
}

#[tokio::test]
async fn check_capability_ipc_enforces_so_peercred_and_expiry() {
    let uid = current_uid();
    let clock = Arc::new(SystemMonotonicClock::new());
    let (key, journal, _writer, dir) = spawn_test_audit_journal("cap", 0x33);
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
            key,
            journal,
        )
        .expect("SafetyPlaneEngine::new"),
    );
    let _dir_cleanup = dir;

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

/// Fail-closed: `arkhe-safety-daemon` deve recusar inicialização sem `--audit-log`
/// ou sem chave Ed25519 explícita (`--audit-signing-key-hex` / env).
#[test]
fn daemon_rejects_startup_without_mandatory_audit_log_or_signing_key() {
    let bin = env!("CARGO_BIN_EXE_arkhe-safety-daemon");
    let sock = PathBuf::from(format!(
        "/tmp/arkhe-safety-failclosed-{}.sock",
        std::process::id()
    ));

    let missing_both = Command::new(bin)
        .env_remove("ARKHE_SAFETY_AUDIT_LOG")
        .env_remove("ARKHE_SAFETY_AUDIT_SIGNING_KEY_HEX")
        .arg("--socket")
        .arg(&sock)
        .output()
        .expect("run daemon without audit log");
    assert!(
        !missing_both.status.success(),
        "daemon deve falhar fechado sem --audit-log e sem chave"
    );

    let missing_key = Command::new(bin)
        .env_remove("ARKHE_SAFETY_AUDIT_SIGNING_KEY_HEX")
        .arg("--socket")
        .arg(&sock)
        .arg("--audit-log")
        .arg("/tmp/arkhe-safety-failclosed-audit.ndjson")
        .output()
        .expect("run daemon without signing key");
    assert!(
        !missing_key.status.success(),
        "daemon deve falhar fechado sem chave Ed25519 explícita"
    );
}

/// Fail-closed: UIDs desconhecidos são rejeitados em todos os comandos IPC.
#[test]
fn unknown_uid_is_rejected_for_all_ipc_commands() {
    let uid = current_uid();
    let clock = Arc::new(SystemMonotonicClock::new());
    let (key, journal, _writer, dir) = spawn_test_audit_journal("unknown-uid", 0x34);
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
            capabilities: Vec::new(),
        },
        clock,
        key,
        journal,
    )
    .expect("SafetyPlaneEngine::new");

    let rogue_uid = uid.saturating_add(42);
    for cmd in [
        SafetyIpcCommand::Status,
        SafetyIpcCommand::Health,
        SafetyIpcCommand::Heartbeat {
            seq: 1,
            onchain_update: None,
        },
        SafetyIpcCommand::PreDispatch {
            intent_digest: "ab".repeat(32),
            action: "Read".into(),
            principal: "rogue".into(),
            policy_digest: None,
            semantic_payload: None,
        },
    ] {
        let resp = engine.handle_command(rogue_uid, None, cmd);
        assert!(!resp.ok, "UID desconhecido deve ser rejeitado");
        assert_eq!(resp.code, REJECTED_AUTHORITY_VIOLATION);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// Verifica que o servidor `/metrics` do `arkhe-safety-daemon` executa em thread OS separada
/// não-pinada (fora da thread Tokio de segurança) e expõe `rpc_requests_total` e
/// `rpc_server_duration_seconds` via loopback.
#[tokio::test]
async fn safety_daemon_metrics_runs_off_pinned_safety_thread_and_serves_rpc_metrics() {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let cpus = available_cpus().expect("available_cpus");
    let safety_core = cpus[0];

    // 1. Verifica em processo que a thread do servidor /metrics é distinta da thread pinada.
    let metrics_handle = arkhe_observability::bootstrap_daemon_metrics_sync(
        "arkhe-safety-daemon",
        Some("127.0.0.1:0"),
    )
    .expect("bootstrap_daemon_metrics_sync")
    .expect("metrics handle");
    let metrics_thread_id = metrics_handle.thread_id();
    let metrics_addr = metrics_handle.local_addr();

    let uid = current_uid();
    let (key, journal, _writer, dir) = spawn_test_audit_journal("metrics-off-pinned", 0x55);
    let safety_thread_id = std::thread::spawn(move || {
        let _ = pin_current_thread_to_cpu(safety_core).expect("pin safety thread");
        let clock = Arc::new(SystemMonotonicClock::new());
        let engine = SafetyPlaneEngine::new(
            SafetyPlaneConfig {
                arkhe_uids: vec![uid],
                operator_uids: vec![uid],
                limits: sample_limits(),
                initial_joints: vec![],
                verifying_key: None,
                watchdog_thresholds: WatchdogThresholds::default(),
                active_stop_config: ActiveStopConfig::default(),
                pinned_cpu: Some(safety_core),
                capabilities: Vec::new(),
            },
            clock,
            key,
            journal,
        )
        .expect("SafetyPlaneEngine::new");
        let resp = engine.handle_command(uid, None, SafetyIpcCommand::Status);
        assert!(resp.ok);
        std::thread::current().id()
    })
    .join()
    .expect("join pinned safety thread");

    assert_ne!(
        metrics_thread_id, safety_thread_id,
        "servidor /metrics deve rodar em thread OS separada da thread pinada de segurança"
    );

    let mut stream = TcpStream::connect(metrics_addr).expect("connect to in-process /metrics");
    stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut body = String::new();
    stream.read_to_string(&mut body).unwrap();
    assert!(body.starts_with("HTTP/1.1 200 OK"));
    assert!(body.contains("rpc_requests_total"));
    assert!(body.contains("rpc_server_duration_seconds_bucket"));
    assert!(body.contains("service=\"arkhe-safety-daemon\""));
    assert!(body.contains("rpc_method=\"status\""));
    metrics_handle.shutdown();
    let _ = std::fs::remove_dir_all(&dir);

    // 2. Verifica ponta a ponta no binário com `--metrics-bind 127.0.0.1:0`.
    let sock = PathBuf::from(format!(
        "/tmp/arkhe-safety-metrics-{}.sock",
        std::process::id()
    ));
    let audit_log = PathBuf::from(format!(
        "/tmp/arkhe-safety-metrics-{}-audit.ndjson",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&sock);
    let _ = std::fs::remove_file(&audit_log);

    let signing_key_hex = hex::encode([0x59u8; 32]);
    let mut daemon = Command::new(env!("CARGO_BIN_EXE_arkhe-safety-daemon"))
        .arg("--socket")
        .arg(&sock)
        .arg("--cpu-core")
        .arg(safety_core.to_string())
        .arg("--arkhe-uids")
        .arg(uid.to_string())
        .arg("--audit-log")
        .arg(&audit_log)
        .arg("--audit-signing-key-hex")
        .arg(&signing_key_hex)
        .arg("--metrics-bind")
        .arg("127.0.0.1:0")
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn arkhe-safety-daemon with --metrics-bind");

    let stdout = daemon.stdout.take().expect("daemon stdout");
    let mut reader = BufReader::new(stdout);
    let mut ready_line = String::new();
    reader
        .read_line(&mut ready_line)
        .expect("read daemon readiness line");
    let ready: serde_json::Value =
        serde_json::from_str(ready_line.trim()).expect("parse readiness json");
    assert_eq!(ready["status"], "ready");
    let bin_metrics_addr = ready["metrics_addr"]
        .as_str()
        .expect("metrics_addr deve constar na linha de prontidão");

    let hb = send_ipc_command(
        &sock,
        &SafetyIpcCommand::Heartbeat {
            seq: 1,
            onchain_update: None,
        },
    )
    .await
    .expect("heartbeat IPC");
    assert!(hb.ok);

    let mut bin_stream =
        TcpStream::connect(bin_metrics_addr).expect("connect to daemon /metrics loopback");
    bin_stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut bin_body = String::new();
    bin_stream.read_to_string(&mut bin_body).unwrap();
    assert!(bin_body.starts_with("HTTP/1.1 200 OK"));
    assert!(bin_body.contains("rpc_requests_total"));
    assert!(bin_body.contains("rpc_server_duration_seconds_bucket"));
    assert!(bin_body.contains("service=\"arkhe-safety-daemon\""));
    assert!(bin_body.contains("rpc_method=\"heartbeat\""));

    let _ = daemon.kill();
    let _ = daemon.wait();
    let _ = std::fs::remove_file(&sock);
    let _ = std::fs::remove_file(&audit_log);
}

/// Fail-closed: `CompositeHardwareEStopDriver` deve propagar falhas de I/O do `HardwareStopSink`
/// via estado atômico (`is_sink_faulted() == true`, `is_sto_latched() == true`, erro em
/// `command_stop` e bloqueio de `clear_latches`) e propagar `TrySendError::Full` e
/// `TrySendError::Disconnected` como `Err(...)` sem descarte silencioso.
#[test]
fn composite_hardware_estop_propagates_sink_channel_and_io_errors_fail_closed() {
    use arkhe_ethercat_types::barrier::SimulatedFsoePlcBridge;
    use arkhe_gate::{HardwareStopSink, WatchdogStage};
    use arkhe_safety_core::{SafetyLayer, SafetyLimits};
    use arkhe_safety_daemon::hardware::{
        CompositeHardwareEStopDriver, HardwareEStopDriver, HardwareStopCommand,
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Condvar, Mutex};
    use std::time::Instant;

    let make_primary = |seed: u8| -> Arc<dyn HardwareEStopDriver> {
        let plc_key = [seed; 32];
        let bridge = Arc::new(SimulatedFsoePlcBridge::new(plc_key, 100_000));
        let layer = SafetyLayer::with_uniform_limits(SafetyLimits::default(), plc_key);
        Arc::new(EtherCatHardwareEStopAdapter::with_fsoe_bridge(
            bridge, layer,
        ))
    };

    // 1. Falha de I/O em segundo plano no `HardwareStopSink` deve travar `is_sto_latched()` em
    // modo fail-closed mesmo que o sink não marque `is_estop_active()`.
    struct FailingIoSink {
        calls: AtomicUsize,
    }
    impl HardwareStopSink for FailingIoSink {
        fn trigger_estop(&self, _stage: WatchdogStage, _reason: &str) -> std::io::Result<()> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(std::io::Error::other("simulated_sysfs_io_failure"))
        }

        fn is_estop_active(&self) -> bool {
            false
        }
    }

    let primary_io = make_primary(0x61);
    let failing_sink = Arc::new(FailingIoSink {
        calls: AtomicUsize::new(0),
    });
    let driver_io = CompositeHardwareEStopDriver::try_new(primary_io, failing_sink.clone())
        .expect("CompositeHardwareEStopDriver::try_new");

    driver_io
        .command_stop(HardwareStopCommand::QuickStop, "probe_io_fault")
        .expect("enfileiramento inicial do QuickStop deve aceitar antes do erro assíncrono");

    let deadline = Instant::now() + Duration::from_secs(2);
    while (failing_sink.calls.load(Ordering::SeqCst) == 0 || !driver_io.is_sto_latched())
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(5));
    }

    assert!(
        failing_sink.calls.load(Ordering::SeqCst) >= 1,
        "worker de segundo plano deve invocar trigger_estop no sink"
    );
    assert!(
        driver_io.is_sink_faulted(),
        "falha de I/O em HardwareStopSink::trigger_estop deve marcar is_sink_faulted()=true"
    );
    assert!(
        driver_io.is_sto_latched(),
        "falha de I/O em HardwareStopSink::trigger_estop deve travar is_sto_latched() em fail-closed"
    );
    assert!(
        driver_io.clear_latches().is_err(),
        "clear_latches deve falhar fechado quando o sink não suporta reset"
    );
    let follow_up_err = driver_io
        .command_stop(HardwareStopCommand::QuickStop, "after_io_fault")
        .expect_err("command_stop após falha persistente de I/O no sink deve retornar Err");
    assert!(
        follow_up_err.contains("sink"),
        "erro de command_stop após falha do sink deve ser explícito: {follow_up_err}"
    );

    // 2. Saturação do canal (`TrySendError::Full`) deve retornar Err em `command_stop` e travar STO.
    struct BlockingSink {
        entered: AtomicBool,
        release: Mutex<bool>,
        cv: Condvar,
    }
    impl BlockingSink {
        fn new() -> Self {
            Self {
                entered: AtomicBool::new(false),
                release: Mutex::new(false),
                cv: Condvar::new(),
            }
        }
        fn release_all(&self) {
            let mut guard = self.release.lock().expect("blocking sink mutex");
            *guard = true;
            self.cv.notify_all();
        }
    }
    impl HardwareStopSink for BlockingSink {
        fn trigger_estop(&self, _stage: WatchdogStage, _reason: &str) -> std::io::Result<()> {
            self.entered.store(true, Ordering::SeqCst);
            let mut guard = self.release.lock().expect("blocking sink mutex");
            while !*guard {
                guard = self.cv.wait(guard).expect("blocking sink condvar");
            }
            Ok(())
        }

        fn is_estop_active(&self) -> bool {
            false
        }
    }

    let primary_full = make_primary(0x62);
    let blocking_sink = Arc::new(BlockingSink::new());
    let driver_full = CompositeHardwareEStopDriver::try_new(primary_full, blocking_sink.clone())
        .expect("CompositeHardwareEStopDriver::try_new");

    driver_full
        .command_stop(HardwareStopCommand::QuickStop, "block_worker")
        .expect("primeira mensagem deve entrar no worker");

    let enter_deadline = Instant::now() + Duration::from_secs(2);
    while !blocking_sink.entered.load(Ordering::SeqCst) && Instant::now() < enter_deadline {
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(
        blocking_sink.entered.load(Ordering::SeqCst),
        "worker precisa estar bloqueado dentro de trigger_estop para saturar o canal"
    );

    let mut full_err = None;
    for i in 0..256 {
        if let Err(err) =
            driver_full.command_stop(HardwareStopCommand::QuickStop, &format!("flood_{i}"))
        {
            full_err = Some(err);
            break;
        }
    }
    blocking_sink.release_all();

    let full_err = full_err.expect(
        "canal cheio (TrySendError::Full) deve propagar Err explicitamente em command_stop",
    );
    assert!(
        full_err.contains("full") || full_err.contains("channel"),
        "erro de canal cheio deve identificar a saturação do canal: {full_err}"
    );
    assert!(
        driver_full.is_sink_faulted(),
        "saturação do canal do sink deve marcar is_sink_faulted()=true"
    );
    assert!(
        driver_full.is_sto_latched(),
        "saturação do canal do sink deve travar is_sto_latched() em modo fail-closed"
    );

    // 3. Desconexão do canal (`TrySendError::Disconnected`) deve retornar Err e travar STO.
    struct PanickingSink;
    impl HardwareStopSink for PanickingSink {
        fn trigger_estop(&self, _stage: WatchdogStage, _reason: &str) -> std::io::Result<()> {
            panic!("simulated_sink_worker_crash");
        }

        fn is_estop_active(&self) -> bool {
            false
        }
    }

    let primary_disc = make_primary(0x63);
    let driver_disc = CompositeHardwareEStopDriver::try_new(primary_disc, Arc::new(PanickingSink))
        .expect("CompositeHardwareEStopDriver::try_new");
    let _ = driver_disc.command_stop(HardwareStopCommand::QuickStop, "crash_worker");

    let disc_deadline = Instant::now() + Duration::from_secs(2);
    let mut disc_err = None;
    while Instant::now() < disc_deadline {
        if let Err(err) =
            driver_disc.command_stop(HardwareStopCommand::QuickStop, "probe_disconnected")
        {
            disc_err = Some(err);
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    let disc_err = disc_err.expect(
        "canal desconectado (TrySendError::Disconnected) deve propagar Err em command_stop",
    );
    assert!(
        disc_err.contains("disconnected") || disc_err.contains("channel"),
        "erro de desconexão deve identificar canal desconectado: {disc_err}"
    );
    assert!(
        driver_disc.is_sink_faulted(),
        "canal desconectado do sink deve marcar is_sink_faulted()=true"
    );
    assert!(
        driver_disc.is_sto_latched(),
        "canal desconectado do sink deve travar is_sto_latched() em modo fail-closed"
    );
    assert!(
        driver_disc.clear_latches().is_err(),
        "clear_latches deve falhar fechado quando o canal do sink está desconectado"
    );
}

/// Reset supervisionado (`OperatorReset` / `clear_latches()`) deve limpar o latch do
/// `FileHardwareStopSink` em `CompositeHardwareEStopDriver` após `QuickStop`, restabelecendo
/// a operação nominal (`is_sto_latched() == false` e `allowed == true`).
#[test]
fn composite_hardware_estop_operator_reset_clears_sto_latch_after_quick_stop() {
    use arkhe_ethercat_types::barrier::SimulatedFsoePlcBridge;
    use arkhe_gate::{FileHardwareStopSink, HardwareStopSink};
    use arkhe_safety_core::{SafetyLayer, SafetyLimits};
    use arkhe_safety_daemon::hardware::{
        CompositeHardwareEStopDriver, HardwareEStopDriver, HardwareStopCommand,
    };
    use std::time::Instant;

    let uid = current_uid();
    let operator_uid = uid.saturating_add(1);
    let clock = Arc::new(MockMonotonicClock::new(20_000_000_000));
    let (key, journal, _writer, dir) = spawn_test_audit_journal("composite-reset", 0x67);
    let estop_path = dir.join("estop.signal");

    let plc_key = [0x67u8; 32];
    let bridge = Arc::new(SimulatedFsoePlcBridge::new(plc_key, 200_000));
    let layer = SafetyLayer::with_uniform_limits(SafetyLimits::default(), plc_key);
    let primary: Arc<dyn HardwareEStopDriver> = Arc::new(
        EtherCatHardwareEStopAdapter::with_fsoe_bridge(bridge, layer),
    );
    let file_sink = Arc::new(FileHardwareStopSink::new(estop_path.clone()));
    let composite = Arc::new(
        CompositeHardwareEStopDriver::try_new(primary, file_sink.clone())
            .expect("CompositeHardwareEStopDriver::try_new"),
    );

    // 1. Verifica `QuickStop` direto + `clear_latches()` no driver composto.
    composite
        .command_stop(HardwareStopCommand::QuickStop, "watchdog_active_stop")
        .expect("QuickStop inicial deve ser aceito");

    let latch_deadline = Instant::now() + Duration::from_secs(2);
    while !file_sink.is_estop_active() && Instant::now() < latch_deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        file_sink.is_estop_active(),
        "FileHardwareStopSink deve ficar ativo após QuickStop"
    );
    assert!(
        composite.is_sto_latched(),
        "CompositeHardwareEStopDriver deve refletir o latch ativo do sink"
    );

    composite
        .clear_latches()
        .expect("clear_latches() supervisionado deve limpar primary e FileHardwareStopSink");
    assert!(
        !file_sink.is_estop_active(),
        "FileHardwareStopSink deve ser limpo após clear_latches()"
    );
    assert!(
        !composite.is_sto_latched(),
        "is_sto_latched() deve retornar false após clear_latches()"
    );
    assert!(
        !composite.is_quick_stop_latched(),
        "is_quick_stop_latched() deve retornar false após clear_latches()"
    );

    // 2. Verifica ponta a ponta via `SafetyPlaneEngine` + `OperatorReset` após escalonamento.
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
            capabilities: Vec::new(),
        },
        clock.clone(),
        key,
        journal,
    )
    .expect("SafetyPlaneEngine::new")
    .with_hardware_driver(composite.clone());

    // 500 ms -> ActiveStop (QuickStop); 2000 ms -> DeEnergized (apto a OperatorReset).
    clock.advance_ms(500);
    let (s_active, _) = engine.tick_watchdog();
    assert_eq!(s_active, EStopState::ActiveStop);

    let active_deadline = Instant::now() + Duration::from_secs(2);
    while !file_sink.is_estop_active() && Instant::now() < active_deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(composite.is_sto_latched());

    clock.advance_ms(1_500);
    let (s_deenergized, _) = engine.tick_watchdog();
    assert_eq!(s_deenergized, EStopState::DeEnergized);

    let reset_resp = engine.handle_command(
        operator_uid,
        None,
        SafetyIpcCommand::OperatorReset {
            reason: "post_quick_stop_inspection_ok".into(),
        },
    );
    assert!(
        reset_resp.ok,
        "OperatorReset autorizado deve suceder: {reset_resp:?}"
    );
    assert_eq!(reset_resp.safety_state, EStopState::Nominal);
    assert!(
        !reset_resp.sto_latched,
        "OperatorReset deve limpar sto_latched inclusive no FileHardwareStopSink"
    );
    assert!(
        !reset_resp.quick_stop_latched,
        "OperatorReset deve limpar quick_stop_latched"
    );
    assert!(
        reset_resp.allowed,
        "operação nominal deve ser restabelecida após OperatorReset"
    );
    assert!(
        !composite.is_sto_latched(),
        "driver composto não pode permanecer travado após OperatorReset"
    );

    let status_resp = engine.handle_command(uid, None, SafetyIpcCommand::Status);
    assert!(status_resp.ok);
    assert!(!status_resp.sto_latched);
    assert!(status_resp.allowed);

    let _ = std::fs::remove_dir_all(&dir);
}

/// Teste consumidor ponta a ponta: quórum físico `3/5` custódios em `hardware.rs` e beacon
/// criptográfico `LEASH` em `watchdog.rs` acoplados ao `SafetyPlaneEngine` devem disparar
/// `SafeTorqueOff` no barramento FSoE em modo fail-closed e bloquear reset unilateral.
#[test]
fn quorum_3_of_5_and_leash_beacon_enforce_physical_sto_fail_closed() {
    use arkhe_ethercat_types::barrier::SimulatedFsoePlcBridge;
    use arkhe_safety_core::{SafetyLayer, SafetyLimits};
    use arkhe_safety_daemon::{
        hardware::{
            sign_custodian_vote, CustodianAction, CustodianKey, CustodianQuorumCertificate,
            HardwareEStopDriver, PhysicalCustodianQuorum, QuorumGuardedHardwareEStopDriver,
            FAIL_CLOSED_QUORUM_3_OF_5_REQUIRED, PHYSICAL_CUSTODIAN_COUNT,
        },
        watchdog::{
            sign_leash_beacon, LeashBeaconConfig, LeashBeaconState, WatchdogLevel,
            DEFAULT_LEASH_BEACON_ID,
        },
    };
    use ed25519_dalek::SigningKey;

    let uid = current_uid();
    let operator_uid = uid.saturating_add(1);
    let clock = Arc::new(MockMonotonicClock::new(30_000_000_000));
    let (key, journal, _writer, dir) = spawn_test_audit_journal("quorum-leash-e2e", 0x73);

    // 1. Configura quórum físico 3/5 custódios sobre o barramento FSoE Safety PLC.
    let mut custodian_keys = Vec::with_capacity(PHYSICAL_CUSTODIAN_COUNT);
    let mut custodian_signers = Vec::with_capacity(PHYSICAL_CUSTODIAN_COUNT);
    for i in 0..PHYSICAL_CUSTODIAN_COUNT {
        let sk = SigningKey::from_bytes(&[(i as u8) + 0x31; 32]);
        custodian_keys.push(
            CustodianKey::new(format!("custodio-{}", i + 1), sk.verifying_key())
                .expect("custódio válido"),
        );
        custodian_signers.push(sk);
    }
    let quorum = Arc::new(PhysicalCustodianQuorum::new(custodian_keys).expect("quórum 3/5"));
    let plc_key = [0x73u8; 32];
    let bridge = Arc::new(SimulatedFsoePlcBridge::new(plc_key, 200_000));
    let layer = SafetyLayer::with_uniform_limits(SafetyLimits::default(), plc_key);
    let ethercat = Arc::new(EtherCatHardwareEStopAdapter::with_fsoe_bridge(
        bridge, layer,
    ));
    let guarded = Arc::new(QuorumGuardedHardwareEStopDriver::new(
        ethercat.clone(),
        quorum.clone(),
    ));

    // 2. Configura beacon criptográfico LEASH embutido no HierarchicalWatchdog do motor.
    let leash_sk = SigningKey::from_bytes(&[0x99u8; 32]);
    let leash_cfg = LeashBeaconConfig::try_new(
        DEFAULT_LEASH_BEACON_ID,
        leash_sk.verifying_key(),
        1_000_000_000, // 1 s max TTL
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
            capabilities: Vec::new(),
        },
        clock.clone(),
        key,
        journal,
    )
    .expect("SafetyPlaneEngine::new")
    .with_hardware_driver(guarded.clone())
    .with_leash_beacon(leash_cfg);

    // 3. Arma o beacon LEASH com quadro assinado válido (TTL = 200 ms).
    let arm_frame = sign_leash_beacon("LEASH", 1, 1, 200_000_000, false, &leash_sk);
    assert_eq!(
        engine
            .record_leash_beacon(&arm_frame)
            .expect("beacon LEASH válido"),
        LeashBeaconState::Armed
    );
    let (state_ok, level_ok) = engine.tick_watchdog();
    assert_eq!(state_ok, EStopState::Nominal);
    assert_eq!(level_ok, WatchdogLevel::Healthy);
    assert!(!guarded.is_sto_latched());

    // 4. Expiração do TTL do beacon LEASH (mesmo com heartbeat local fresco) dispara STO no FSoE.
    clock.advance_ms(250);
    let hb = engine.handle_command(
        uid,
        None,
        SafetyIpcCommand::Heartbeat {
            seq: 1,
            onchain_update: None,
        },
    );
    assert!(hb.ok);

    // Em CG-5 (Nominal -> ActiveStop -> DeEnergized), o primeiro tick com LEASH expirado
    // já dispara SafeTorqueOff imediato no barramento FSoE e o tick seguinte conclui DeEnergized.
    let (state_expired_1, level_expired) = engine.tick_watchdog();
    assert_eq!(state_expired_1, EStopState::ActiveStop);
    assert_eq!(level_expired, WatchdogLevel::CertifiedDeEnergized);
    assert_eq!(engine.leash_state(), LeashBeaconState::Expired);
    assert!(
        guarded.is_sto_latched(),
        "expiração do beacon LEASH deve acionar SafeTorqueOff imediatamente no barramento FSoE"
    );
    assert_eq!(ethercat.sto_invocations(), 1);

    let (state_expired_2, _) = engine.tick_watchdog();
    assert_eq!(state_expired_2, EStopState::DeEnergized);

    // 5. OperatorReset unilateral via IPC é rejeitado fail-closed pelo quórum 3/5.
    let unilateral_reset = engine.handle_command(
        operator_uid,
        None,
        SafetyIpcCommand::OperatorReset {
            reason: "tentativa_unilateral".into(),
        },
    );
    assert!(
        !unilateral_reset.ok,
        "OperatorReset unilateral deve falhar fechado sob quórum 3/5"
    );
    assert!(
        unilateral_reset
            .error
            .as_deref()
            .unwrap_or_default()
            .contains(FAIL_CLOSED_QUORUM_3_OF_5_REQUIRED),
        "erro deve citar FAIL_CLOSED_QUORUM_3_OF_5_REQUIRED: {unilateral_reset:?}"
    );
    assert!(guarded.is_sto_latched());

    // 6. Revogação explícita do beacon LEASH exige quórum 3/5 (época superior) para re-arme.
    let revoke_frame = sign_leash_beacon("LEASH", 1, 2, 0, true, &leash_sk);
    assert_eq!(
        engine
            .record_leash_beacon(&revoke_frame)
            .expect("revogação LEASH assinada"),
        LeashBeaconState::Revoked
    );
    assert_eq!(engine.leash_state(), LeashBeaconState::Revoked);

    // Certificado 3/5 com época 2 re-arma o beacon LEASH e certificado 3/5 com época 3 limpa latch físico.
    let renew_cert = CustodianQuorumCertificate {
        action: CustodianAction::RenewLeash,
        epoch: 2,
        reason: "rearme_leash_pos_inspecao".into(),
        votes: [0usize, 1, 2]
            .into_iter()
            .map(|idx| {
                sign_custodian_vote(
                    format!("custodio-{}", idx + 1),
                    CustodianAction::RenewLeash,
                    2,
                    "rearme_leash_pos_inspecao",
                    &custodian_signers[idx],
                )
            })
            .collect(),
    };
    engine
        .reset_leash_with_quorum(&quorum, &renew_cert, 500_000_000)
        .expect("quórum 3/5 deve re-armar beacon LEASH");
    assert_eq!(engine.leash_state(), LeashBeaconState::Armed);

    let clear_cert = CustodianQuorumCertificate {
        action: CustodianAction::ClearHardwareLatch,
        epoch: 3,
        reason: "liberacao_fisica_supervisionada".into(),
        votes: [2usize, 3, 4]
            .into_iter()
            .map(|idx| {
                sign_custodian_vote(
                    format!("custodio-{}", idx + 1),
                    CustodianAction::ClearHardwareLatch,
                    3,
                    "liberacao_fisica_supervisionada",
                    &custodian_signers[idx],
                )
            })
            .collect(),
    };
    guarded
        .clear_latches_with_quorum(&clear_cert)
        .expect("quórum 3/5 deve limpar latch físico no PLC");
    assert!(!guarded.is_sto_latched());

    let _ = std::fs::remove_dir_all(&dir);
}
