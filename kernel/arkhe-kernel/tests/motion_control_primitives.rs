#![cfg(all(feature = "sqlite-broker", feature = "test-utils"))]

//! Testes de integração consumidores para as 9 primitivas de controle de movimento pendentes:
//! `PID`, `Cascaded Loops`, `Feedforward`, `Gravity Compensation`, `Input Shaping`,
//! `Pure Pursuit`, `LQR`, `MPC` e `Impedance Control`.
//!
//! Cada teste exercita ponta a ponta:
//! - contrato [`MotionController`] acoplado à [`SafetyLayer`] e ao [`SafetyPlane`];
//! - execução no [`AuthorizedActionExecutor`] na ordem normativa `safety -> token -> execução`;
//! - cumprimento do orçamento determinístico de `1 kHz` (`<= 1 ms` por ciclo) e `DualLatencyEnvelope`;
//! - saturação determinística de torque/velocidade/jerk;
//! - rejeição fail-closed de entradas `NaN`/`±Inf`, violação de limite de junta (`joint_index >= 33`)
//!   e veto de E-stop de hardware.

use arkhe_core::Digest32;
use arkhe_gate::SafetyPlaneSinkExt;
use arkhe_kernel::authorized_action_executor::{
    canonical_joint_actuator_id, journal_path_for_db, kill_switch_shm_path_for_db,
    sign_authorization_token, ActionProposal, ActuatorDispatcher, AuthenticatedOperator,
    AuthorizedActionExecutor, BlockedCode, Ed25519AuthorizationStore, ExecutionDecision,
    LatencyTelemetrySample, LoopbackMcuTransport, McuSafetyPlaneClient, SafeActuatorCommand,
    SafetyLimits, SafetyPlane, SafetyRejection, WatchdogStage,
};
use arkhe_kernel::motion_control::{
    CascadedLoopController, CascadedLoopInput, FeedforwardController, FeedforwardInput,
    GravityCompensationController, GravityCompensationInput, ImpedanceController, ImpedanceInput,
    InputShapingController, InputShapingInput, LqrController, LqrInput, MotionControlError,
    MotionControlKind, MotionController, MpcController, MpcInput, PidController, PidInput,
    PurePursuitController, PurePursuitInput, VerifiedMotionOutput, Waypoint2D,
    CONTROL_LOOP_BUDGET_NS, DEFAULT_MAX_JERK_RADPS3, NOMINAL_CONTROL_DT_S, STANDARD_GRAVITY_MPS2,
};
use arkhe_kernel::rt_frame_shm::rt_frame_shm_path_for_journal;
use arkhe_safety_core::{SafetyLayer, DOF_COUNT};
use ed25519_dalek::SigningKey;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

struct CountingDispatcher(Arc<AtomicUsize>);

impl ActuatorDispatcher for CountingDispatcher {
    fn dispatch(&self, _command: &SafeActuatorCommand) -> Result<Vec<u8>, String> {
        self.0.fetch_add(1, Ordering::AcqRel);
        Ok(b"OK".to_vec())
    }
}

struct MotionHarness {
    db_path: PathBuf,
    limits: SafetyLimits,
    safety_layer: SafetyLayer,
    safety_plane: SafetyPlane,
    executor: AuthorizedActionExecutor<
        Ed25519AuthorizationStore,
        CountingDispatcher,
        McuSafetyPlaneClient<LoopbackMcuTransport>,
    >,
    token_sk: SigningKey,
    dispatches: Arc<AtomicUsize>,
    nonce_counter: u64,
}

impl MotionHarness {
    fn new(tag: &str, limits: SafetyLimits) -> Self {
        let id = uuid::Uuid::new_v4();
        let db_path = std::env::temp_dir().join(format!("arkhe-motion-{tag}-{id}.sqlite"));
        cleanup_all(&db_path);

        let token_sk = SigningKey::from_bytes(&[0x5Au8; 32]);
        let dispatches = Arc::new(AtomicUsize::new(0));
        let client = McuSafetyPlaneClient::new_loopback_energized_for_test(limits);
        let executor = AuthorizedActionExecutor::open_halted(
            &db_path,
            client,
            Ed25519AuthorizationStore::from_signing_key(&token_sk),
            CountingDispatcher(Arc::clone(&dispatches)),
        )
        .expect("falha ao inicializar AuthorizedActionExecutor");

        let op = AuthenticatedOperator::from_verified_boundary("operator:motion-primitives")
            .expect("operador autenticado válido");
        executor
            .disengage_kill_switch(&op, "teste consumidor de primitivas de movimento", 1_000)
            .expect("falha ao desengajar kill switch");
        assert_eq!(
            executor
                .forward_heartbeat(1_000)
                .expect("heartbeat nominal inicial"),
            WatchdogStage::Nominal
        );

        let safety_layer = SafetyLayer::with_default_thresholds([limits; DOF_COUNT]);
        let safety_plane = SafetyPlane::new(limits);

        Self {
            db_path,
            limits,
            safety_layer,
            safety_plane,
            executor,
            token_sk,
            dispatches,
            nonce_counter: 1,
        }
    }

    fn execute_verified(&mut self, tag: &str, output: VerifiedMotionOutput) -> f64 {
        let idx = self.nonce_counter;
        self.nonce_counter += 1;
        let state_hash = Digest32::blake3(b"MOTION-STATE\0", tag.as_bytes());
        let joint_index = output.joint_command.joint_index;
        let actuator_id = canonical_joint_actuator_id(joint_index)
            .unwrap_or_else(|| {
                panic!("primitiva {tag}: índice de junta fora da tabela canônica: {joint_index}")
            })
            .to_owned();
        let proposal = ActionProposal {
            actuator_id,
            joint_index,
            proposal_hash: Digest32::blake3(b"MOTION-PROP\0", &idx.to_le_bytes()),
            nonce: Digest32::blake3(b"MOTION-NONCE\0", &idx.to_le_bytes()),
            context_id: Digest32::blake3(b"MOTION-CTX\0", tag.as_bytes()),
            requested_torque_nm: output.joint_command.torque_nm,
            requested_velocity_radps: output.joint_command.velocity_radps,
            requested_position_rad: output.joint_command.position_rad,
            payload: vec![output.joint_command.joint_index],
        };
        let token = sign_authorization_token(
            &self.token_sk,
            proposal.proposal_hash,
            state_hash,
            proposal.nonce,
            proposal.context_id,
            i64::MAX,
        );
        assert_eq!(
            self.executor
                .forward_heartbeat(1_000 + idx as i64)
                .expect("heartbeat nominal pré-despacho"),
            WatchdogStage::Nominal
        );

        let telemetry = LatencyTelemetrySample::from_elapsed_ns(500_000, 18_000_000);
        let decision = self.executor.execute_within_envelope(
            &proposal,
            &token,
            state_hash,
            1_000 + idx as i64,
            telemetry,
        );
        match decision {
            ExecutionDecision::Approved(receipt) => {
                assert!(receipt.applied_torque_nm.is_finite());
                assert!(receipt.applied_torque_nm.abs() <= self.limits.max_torque_nm() + 1e-9);
                receipt.applied_torque_nm
            }
            other => panic!("primitiva {tag} deveria ser aprovada no executor: {other:?}"),
        }
    }

    fn assert_rejects_invalid_joint_in_executor(&mut self, tag: &str) {
        let before = self.dispatches.load(Ordering::Acquire);
        let idx = self.nonce_counter;
        self.nonce_counter += 1;
        let state_hash = Digest32::blake3(b"MOTION-INVALID-STATE\0", tag.as_bytes());
        let proposal = ActionProposal {
            actuator_id: format!("invalid_joint_{tag}"),
            joint_index: DOF_COUNT as u8,
            proposal_hash: Digest32::blake3(b"MOTION-INVALID-PROP\0", &idx.to_le_bytes()),
            nonce: Digest32::blake3(b"MOTION-INVALID-NONCE\0", &idx.to_le_bytes()),
            context_id: Digest32::blake3(b"MOTION-INVALID-CTX\0", tag.as_bytes()),
            requested_torque_nm: 2.0,
            requested_velocity_radps: 0.2,
            requested_position_rad: 0.1,
            payload: Vec::new(),
        };
        let token = sign_authorization_token(
            &self.token_sk,
            proposal.proposal_hash,
            state_hash,
            proposal.nonce,
            proposal.context_id,
            i64::MAX,
        );
        let decision = self
            .executor
            .execute(&proposal, &token, state_hash, 1_000 + idx as i64);
        assert_eq!(
            decision.blocked_code(),
            Some(BlockedCode::BlockedSafetyViolation),
            "primitiva {tag}: joint_index = 33 deve falhar fechado no executor"
        );
        assert_eq!(
            self.dispatches.load(Ordering::Acquire),
            before,
            "primitiva {tag}: comando inválido não pode incrementar despacho"
        );
    }

    fn assert_rejects_nan_in_executor(&mut self, tag: &str, joint_index: u8) {
        let before = self.dispatches.load(Ordering::Acquire);
        let idx = self.nonce_counter;
        self.nonce_counter += 1;
        let state_hash = Digest32::blake3(b"MOTION-NAN-STATE\0", tag.as_bytes());
        let proposal = ActionProposal {
            actuator_id: canonical_joint_actuator_id(joint_index)
                .unwrap_or_else(|| {
                    panic!(
                        "primitiva {tag}: índice de junta fora da tabela canônica: {joint_index}"
                    )
                })
                .to_owned(),
            joint_index,
            proposal_hash: Digest32::blake3(b"MOTION-NAN-PROP\0", &idx.to_le_bytes()),
            nonce: Digest32::blake3(b"MOTION-NAN-NONCE\0", &idx.to_le_bytes()),
            context_id: Digest32::blake3(b"MOTION-NAN-CTX\0", tag.as_bytes()),
            requested_torque_nm: f64::NAN,
            requested_velocity_radps: 0.0,
            requested_position_rad: 0.0,
            payload: Vec::new(),
        };
        let token = sign_authorization_token(
            &self.token_sk,
            proposal.proposal_hash,
            state_hash,
            proposal.nonce,
            proposal.context_id,
            i64::MAX,
        );
        let decision = self
            .executor
            .execute(&proposal, &token, state_hash, 1_000 + idx as i64);
        assert_eq!(
            decision.blocked_code(),
            Some(BlockedCode::BlockedSafetyViolation),
            "primitiva {tag}: torque NaN deve falhar fechado no executor"
        );
        assert_eq!(self.dispatches.load(Ordering::Acquire), before);
    }
}

impl Drop for MotionHarness {
    fn drop(&mut self) {
        let _ = self.executor.shutdown();
        cleanup_all(&self.db_path);
    }
}

fn cleanup_all(db_path: &Path) {
    let _ = std::fs::remove_file(db_path);
    let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
    let jpath = journal_path_for_db(db_path);
    let _ = std::fs::remove_file(&jpath);
    let _ = std::fs::remove_file(rt_frame_shm_path_for_journal(&jpath));
    let _ = std::fs::remove_file(kill_switch_shm_path_for_db(db_path));
}

fn assert_1khz_budget<C: MotionController>(
    controller: &mut C,
    input: C::Input,
    safety_layer: &SafetyLayer,
    safety_plane: &mut SafetyPlane,
    cycles: usize,
) {
    let start = Instant::now();
    for _ in 0..cycles {
        let out = controller
            .step_safe(
                input,
                NOMINAL_CONTROL_DT_S,
                DEFAULT_MAX_JERK_RADPS3,
                safety_layer,
                safety_plane,
                1,
            )
            .expect("ciclo nominal de 1 kHz deve concluir sem erro");
        assert!(out.command.torque_nm.is_finite());
        assert!(out.command.jerk_radps3.abs() <= DEFAULT_MAX_JERK_RADPS3 + 1e-9);
    }
    let avg_ns = start.elapsed().as_nanos() / (cycles as u128);
    assert!(
        avg_ns <= u128::from(CONTROL_LOOP_BUDGET_NS),
        "primitiva {:?} violou orçamento de 1 kHz (média={} ns > {} ns)",
        controller.kind(),
        avg_ns,
        CONTROL_LOOP_BUDGET_NS
    );
}

#[test]
fn motion_control_catalog_covers_all_nine_pending_primitives() {
    assert_eq!(MotionControlKind::ALL.len(), 9);
    let unique: HashSet<&str> = MotionControlKind::ALL
        .iter()
        .map(|kind| kind.as_str())
        .collect();
    assert_eq!(unique.len(), 9);
}

#[test]
fn pid_controller_enforces_safety_token_execution_and_1khz_budget() {
    let limits = SafetyLimits::new(25.0, 4.0, -1.5, 1.5);
    let mut h = MotionHarness::new("pid", limits);
    let mut ctrl = PidController::new(0, 40.0, 5.0, 2.0, 10.0).expect("PID válido");
    assert_eq!(ctrl.kind(), MotionControlKind::Pid);

    // Erro alto satura determinísticamente no limite físico de torque (25 N·m).
    let saturated = ctrl
        .step_safe(
            PidInput {
                target_position_rad: 1.2,
                measured_position_rad: 0.0,
                measured_velocity_radps: 0.2,
            },
            NOMINAL_CONTROL_DT_S,
            DEFAULT_MAX_JERK_RADPS3,
            &h.safety_layer,
            &mut h.safety_plane,
            1,
        )
        .expect("PID deve saturar determinísticamente");
    assert!(saturated.clamped);
    assert!((saturated.joint_command.torque_nm - 25.0).abs() < 1e-9);

    let applied = h.execute_verified("pid", saturated);
    assert!((applied - 25.0).abs() < 1e-6);
    assert_eq!(h.dispatches.load(Ordering::Acquire), 1);

    // Rejeição fail-closed de NaN e Inf.
    let nan_err = ctrl.step_safe(
        PidInput {
            target_position_rad: f64::NAN,
            measured_position_rad: 0.0,
            measured_velocity_radps: 0.0,
        },
        NOMINAL_CONTROL_DT_S,
        DEFAULT_MAX_JERK_RADPS3,
        &h.safety_layer,
        &mut h.safety_plane,
        1,
    );
    assert_eq!(nan_err, Err(MotionControlError::NonFiniteInput));
    let inf_err = ctrl.step_safe(
        PidInput {
            target_position_rad: 0.5,
            measured_position_rad: f64::INFINITY,
            measured_velocity_radps: 0.0,
        },
        NOMINAL_CONTROL_DT_S,
        DEFAULT_MAX_JERK_RADPS3,
        &h.safety_layer,
        &mut h.safety_plane,
        1,
    );
    assert_eq!(inf_err, Err(MotionControlError::NonFiniteInput));
    assert_eq!(
        PidController::new(DOF_COUNT as u8, 10.0, 1.0, 0.1, 1.0).unwrap_err(),
        MotionControlError::InvalidJointIndex {
            joint_index: DOF_COUNT as u8
        }
    );

    h.assert_rejects_invalid_joint_in_executor("pid");
    h.assert_rejects_nan_in_executor("pid", 0);
    assert_1khz_budget(
        &mut ctrl,
        PidInput {
            target_position_rad: 0.3,
            measured_position_rad: 0.1,
            measured_velocity_radps: 0.05,
        },
        &h.safety_layer,
        &mut h.safety_plane,
        200,
    );
}

#[test]
fn cascaded_loops_controller_enforces_safety_token_execution_and_1khz_budget() {
    let limits = SafetyLimits::new(30.0, 3.0, -1.2, 1.2);
    let mut h = MotionHarness::new("cascaded", limits);
    let mut ctrl =
        CascadedLoopController::new(1, 10.0, 2.5, 15.0, 2.0, 5.0).expect("Cascaded válido");
    assert_eq!(ctrl.kind(), MotionControlKind::CascadedLoops);

    let out = ctrl
        .step_safe(
            CascadedLoopInput {
                target_position_rad: 1.0,
                measured_position_rad: 0.0,
                measured_velocity_radps: 0.0,
            },
            NOMINAL_CONTROL_DT_S,
            DEFAULT_MAX_JERK_RADPS3,
            &h.safety_layer,
            &mut h.safety_plane,
            1,
        )
        .expect("malha em cascata nominal");
    // Malha externa saturada em 2.5 rad/s e torque saturado em 30.0 N·m.
    assert!(out.clamped);
    assert!((out.joint_command.velocity_radps - 2.5).abs() < 1e-9);
    assert!((out.joint_command.torque_nm - 30.0).abs() < 1e-9);

    let applied = h.execute_verified("cascaded", out);
    assert!((applied - 30.0).abs() < 1e-6);

    assert_eq!(
        ctrl.step_safe(
            CascadedLoopInput {
                target_position_rad: f64::NEG_INFINITY,
                measured_position_rad: 0.0,
                measured_velocity_radps: 0.0,
            },
            NOMINAL_CONTROL_DT_S,
            DEFAULT_MAX_JERK_RADPS3,
            &h.safety_layer,
            &mut h.safety_plane,
            1,
        ),
        Err(MotionControlError::NonFiniteInput)
    );
    assert_eq!(
        CascadedLoopController::new(33, 5.0, 2.0, 10.0, 1.0, 2.0).unwrap_err(),
        MotionControlError::InvalidJointIndex { joint_index: 33 }
    );
    h.assert_rejects_invalid_joint_in_executor("cascaded");
    h.assert_rejects_nan_in_executor("cascaded", 1);
    assert_1khz_budget(
        &mut ctrl,
        CascadedLoopInput {
            target_position_rad: 0.4,
            measured_position_rad: 0.2,
            measured_velocity_radps: 0.5,
        },
        &h.safety_layer,
        &mut h.safety_plane,
        200,
    );
}

#[test]
fn feedforward_controller_enforces_safety_token_execution_and_1khz_budget() {
    let limits = SafetyLimits::new(35.0, 5.0, -2.0, 2.0);
    let mut h = MotionHarness::new("feedforward", limits);
    let mut ctrl = FeedforwardController::new(2, 0.8, 0.4, 1.2, 10.0).expect("Feedforward válido");
    assert_eq!(ctrl.kind(), MotionControlKind::Feedforward);

    // tau = 0.8*5.0 + 0.4*2.0 + 1.2*1.0 + 10.0*(0.5 - 0.3) = 4.0 + 0.8 + 1.2 + 2.0 = 8.0 N·m
    let out = ctrl
        .step_safe(
            FeedforwardInput {
                target_position_rad: 0.5,
                target_velocity_radps: 2.0,
                target_acceleration_radps2: 5.0,
                measured_position_rad: 0.3,
            },
            NOMINAL_CONTROL_DT_S,
            DEFAULT_MAX_JERK_RADPS3,
            &h.safety_layer,
            &mut h.safety_plane,
            1,
        )
        .expect("feedforward nominal");
    assert!((out.joint_command.torque_nm - 8.0).abs() < 1e-9);

    let applied = h.execute_verified("feedforward", out);
    assert!((applied - 8.0).abs() < 1e-6);

    assert_eq!(
        ctrl.step_safe(
            FeedforwardInput {
                target_position_rad: 0.5,
                target_velocity_radps: 1.0,
                target_acceleration_radps2: f64::NAN,
                measured_position_rad: 0.3,
            },
            NOMINAL_CONTROL_DT_S,
            DEFAULT_MAX_JERK_RADPS3,
            &h.safety_layer,
            &mut h.safety_plane,
            1,
        ),
        Err(MotionControlError::NonFiniteInput)
    );
    h.assert_rejects_invalid_joint_in_executor("feedforward");
    h.assert_rejects_nan_in_executor("feedforward", 2);
    assert_1khz_budget(
        &mut ctrl,
        FeedforwardInput {
            target_position_rad: 0.5,
            target_velocity_radps: 1.0,
            target_acceleration_radps2: 2.0,
            measured_position_rad: 0.45,
        },
        &h.safety_layer,
        &mut h.safety_plane,
        200,
    );
}

#[test]
fn gravity_compensation_controller_enforces_safety_token_execution_and_1khz_budget() {
    let limits = SafetyLimits::new(40.0, 4.0, -2.0, 2.0);
    let mut h = MotionHarness::new("gravity", limits);
    let mut ctrl =
        GravityCompensationController::new(3, 4.0, 0.35, STANDARD_GRAVITY_MPS2, 0.0, 8.0, 0.5)
            .expect("GravityCompensation válido");
    assert_eq!(ctrl.kind(), MotionControlKind::GravityCompensation);

    // Em q = pi/2, sin(q) = 1.0 -> tau_g = 4.0 * 9.80665 * 0.35 = 13.72931 N·m
    let q = core::f64::consts::FRAC_PI_2;
    let out = ctrl
        .step_safe(
            GravityCompensationInput {
                target_position_rad: q,
                measured_position_rad: q,
                measured_velocity_radps: 0.0,
            },
            NOMINAL_CONTROL_DT_S,
            DEFAULT_MAX_JERK_RADPS3,
            &h.safety_layer,
            &mut h.safety_plane,
            1,
        )
        .expect("compensação gravitacional nominal");
    let expected = 4.0 * STANDARD_GRAVITY_MPS2 * 0.35;
    assert!((out.joint_command.torque_nm - expected).abs() < 1e-6);

    let applied = h.execute_verified("gravity", out);
    assert!((applied - expected).abs() < 1e-5);

    assert_eq!(
        ctrl.step_safe(
            GravityCompensationInput {
                target_position_rad: 0.0,
                measured_position_rad: f64::INFINITY,
                measured_velocity_radps: 0.0,
            },
            NOMINAL_CONTROL_DT_S,
            DEFAULT_MAX_JERK_RADPS3,
            &h.safety_layer,
            &mut h.safety_plane,
            1,
        ),
        Err(MotionControlError::NonFiniteInput)
    );
    h.assert_rejects_invalid_joint_in_executor("gravity");
    h.assert_rejects_nan_in_executor("gravity", 3);
    assert_1khz_budget(
        &mut ctrl,
        GravityCompensationInput {
            target_position_rad: 0.8,
            measured_position_rad: 0.8,
            measured_velocity_radps: 0.0,
        },
        &h.safety_layer,
        &mut h.safety_plane,
        200,
    );
}

#[test]
fn input_shaping_controller_enforces_safety_token_execution_and_1khz_budget() {
    let limits = SafetyLimits::new(30.0, 4.0, -2.0, 2.0);
    let mut h = MotionHarness::new("input_shaping", limits);
    let mut ctrl = InputShapingController::new(4, 10.0, 0.1, NOMINAL_CONTROL_DT_S, 20.0, 1.0)
        .expect("InputShaping ZV válido");
    assert_eq!(ctrl.kind(), MotionControlKind::InputShaping);
    let (a1, a2) = ctrl.impulse_weights();
    assert!((a1 + a2 - 1.0).abs() < 1e-12);
    assert!(a1 > 0.5 && a2 > 0.0);

    // No primeiro degrau de 0 -> 1 rad, o shaper ZV atenua imediatamente para a1 * 1.0.
    let step1 = ctrl
        .step_safe(
            InputShapingInput {
                raw_target_position_rad: 1.0,
                measured_position_rad: 0.0,
                measured_velocity_radps: 0.0,
            },
            NOMINAL_CONTROL_DT_S,
            DEFAULT_MAX_JERK_RADPS3,
            &h.safety_layer,
            &mut h.safety_plane,
            1,
        )
        .expect("input shaping passo 1");
    assert!((step1.joint_command.position_rad - a1).abs() < 1e-9);
    assert!((step1.joint_command.torque_nm - 20.0 * a1).abs() < 1e-9);

    let applied = h.execute_verified("input_shaping", step1);
    assert!((applied - 20.0 * a1).abs() < 1e-6);

    assert_eq!(
        ctrl.step_safe(
            InputShapingInput {
                raw_target_position_rad: f64::NAN,
                measured_position_rad: 0.0,
                measured_velocity_radps: 0.0,
            },
            NOMINAL_CONTROL_DT_S,
            DEFAULT_MAX_JERK_RADPS3,
            &h.safety_layer,
            &mut h.safety_plane,
            1,
        ),
        Err(MotionControlError::NonFiniteInput)
    );
    h.assert_rejects_invalid_joint_in_executor("input_shaping");
    h.assert_rejects_nan_in_executor("input_shaping", 4);
    assert_1khz_budget(
        &mut ctrl,
        InputShapingInput {
            raw_target_position_rad: 1.0,
            measured_position_rad: 0.4,
            measured_velocity_radps: 0.2,
        },
        &h.safety_layer,
        &mut h.safety_plane,
        200,
    );
}

#[test]
fn pure_pursuit_controller_enforces_safety_token_execution_and_1khz_budget() {
    let limits = SafetyLimits::new(25.0, 3.5, -1.0, 1.0);
    let mut h = MotionHarness::new("pure_pursuit", limits);
    let path = [
        Waypoint2D { x_m: 0.5, y_m: 0.0 },
        Waypoint2D { x_m: 1.5, y_m: 0.6 },
        Waypoint2D { x_m: 3.0, y_m: 1.2 },
    ];
    let mut ctrl =
        PurePursuitController::new(5, &path, 1.0, 0.6, 18.0, 2.0).expect("PurePursuit válido");
    assert_eq!(ctrl.kind(), MotionControlKind::PurePursuit);

    // Waypoint à esquerda (+y) deve gerar curvatura e esterçamento positivos.
    let out = ctrl
        .step_safe(
            PurePursuitInput {
                x_m: 0.0,
                y_m: 0.0,
                heading_rad: 0.0,
                forward_velocity_mps: 1.2,
                measured_steer_rad: 0.0,
                measured_steer_rate_radps: 0.0,
            },
            NOMINAL_CONTROL_DT_S,
            DEFAULT_MAX_JERK_RADPS3,
            &h.safety_layer,
            &mut h.safety_plane,
            1,
        )
        .expect("pure pursuit nominal");
    assert!(out.joint_command.position_rad > 0.0);
    assert!(out.joint_command.torque_nm > 0.0);

    let applied = h.execute_verified("pure_pursuit", out);
    assert!(applied > 0.0);

    assert_eq!(
        ctrl.step_safe(
            PurePursuitInput {
                x_m: f64::NAN,
                y_m: 0.0,
                heading_rad: 0.0,
                forward_velocity_mps: 1.0,
                measured_steer_rad: 0.0,
                measured_steer_rate_radps: 0.0,
            },
            NOMINAL_CONTROL_DT_S,
            DEFAULT_MAX_JERK_RADPS3,
            &h.safety_layer,
            &mut h.safety_plane,
            1,
        ),
        Err(MotionControlError::NonFiniteInput)
    );
    h.assert_rejects_invalid_joint_in_executor("pure_pursuit");
    h.assert_rejects_nan_in_executor("pure_pursuit", 5);
    assert_1khz_budget(
        &mut ctrl,
        PurePursuitInput {
            x_m: 0.2,
            y_m: 0.05,
            heading_rad: 0.05,
            forward_velocity_mps: 1.0,
            measured_steer_rad: 0.05,
            measured_steer_rate_radps: 0.02,
        },
        &h.safety_layer,
        &mut h.safety_plane,
        200,
    );
}

#[test]
fn lqr_controller_enforces_safety_token_execution_and_1khz_budget() {
    let limits = SafetyLimits::new(30.0, 4.0, -1.8, 1.8);
    let mut h = MotionHarness::new("lqr", limits);
    let mut ctrl = LqrController::from_discrete_riccati(
        6,
        0.5,
        0.2,
        NOMINAL_CONTROL_DT_S,
        100.0,
        10.0,
        1.0,
        150,
    )
    .expect("LQR DARE válido");
    assert_eq!(ctrl.kind(), MotionControlKind::Lqr);
    let (k_pos, k_vel) = ctrl.gains();
    assert!(k_pos > 0.0 && k_vel > 0.0);

    let out = ctrl
        .step_safe(
            LqrInput {
                target_position_rad: 0.5,
                target_velocity_radps: 0.0,
                measured_position_rad: 0.1,
                measured_velocity_radps: 0.0,
            },
            NOMINAL_CONTROL_DT_S,
            DEFAULT_MAX_JERK_RADPS3,
            &h.safety_layer,
            &mut h.safety_plane,
            1,
        )
        .expect("LQR nominal");
    assert!(out.joint_command.torque_nm > 0.0);

    let applied = h.execute_verified("lqr", out);
    assert!(applied > 0.0);

    assert_eq!(
        ctrl.step_safe(
            LqrInput {
                target_position_rad: 0.5,
                target_velocity_radps: f64::INFINITY,
                measured_position_rad: 0.1,
                measured_velocity_radps: 0.0,
            },
            NOMINAL_CONTROL_DT_S,
            DEFAULT_MAX_JERK_RADPS3,
            &h.safety_layer,
            &mut h.safety_plane,
            1,
        ),
        Err(MotionControlError::NonFiniteInput)
    );
    h.assert_rejects_invalid_joint_in_executor("lqr");
    h.assert_rejects_nan_in_executor("lqr", 6);
    assert_1khz_budget(
        &mut ctrl,
        LqrInput {
            target_position_rad: 0.5,
            target_velocity_radps: 0.0,
            measured_position_rad: 0.3,
            measured_velocity_radps: 0.1,
        },
        &h.safety_layer,
        &mut h.safety_plane,
        200,
    );
}

#[test]
fn mpc_controller_enforces_safety_token_execution_and_1khz_budget() {
    let limits = SafetyLimits::new(28.0, 4.0, -1.8, 1.8);
    let mut h = MotionHarness::new("mpc", limits);
    let mut ctrl =
        MpcController::new(7, 6, 0.4, 0.2, 120.0, 12.0, 0.5, 0.2, 20.0, 8.0).expect("MPC válido");
    assert_eq!(ctrl.kind(), MotionControlKind::Mpc);
    assert_eq!(ctrl.horizon(), 6);

    let out = ctrl
        .step_safe(
            MpcInput {
                target_position_rad: 0.6,
                target_velocity_radps: 0.0,
                measured_position_rad: 0.0,
                measured_velocity_radps: 0.0,
            },
            NOMINAL_CONTROL_DT_S,
            DEFAULT_MAX_JERK_RADPS3,
            &h.safety_layer,
            &mut h.safety_plane,
            1,
        )
        .expect("MPC nominal");
    // Primeiro passo respeita taxa de variação du_limit_nm = 8.0 N·m e move no sentido do alvo.
    assert!(out.joint_command.torque_nm > 0.0);
    assert!(out.joint_command.torque_nm <= 8.0 + 1e-9);

    let applied = h.execute_verified("mpc", out);
    assert!(applied > 0.0);

    assert_eq!(
        ctrl.step_safe(
            MpcInput {
                target_position_rad: 0.6,
                target_velocity_radps: 0.0,
                measured_position_rad: f64::NAN,
                measured_velocity_radps: 0.0,
            },
            NOMINAL_CONTROL_DT_S,
            DEFAULT_MAX_JERK_RADPS3,
            &h.safety_layer,
            &mut h.safety_plane,
            1,
        ),
        Err(MotionControlError::NonFiniteInput)
    );
    h.assert_rejects_invalid_joint_in_executor("mpc");
    h.assert_rejects_nan_in_executor("mpc", 7);
    assert_1khz_budget(
        &mut ctrl,
        MpcInput {
            target_position_rad: 0.6,
            target_velocity_radps: 0.0,
            measured_position_rad: 0.2,
            measured_velocity_radps: 0.1,
        },
        &h.safety_layer,
        &mut h.safety_plane,
        200,
    );
}

#[test]
fn impedance_control_enforces_safety_token_execution_and_1khz_budget() {
    let limits = SafetyLimits::new(30.0, 4.0, -1.8, 1.8);
    let mut h = MotionHarness::new("impedance", limits);
    let mut ctrl =
        ImpedanceController::new(8, 25.0, 3.0, 0.5, 0.8).expect("ImpedanceControl válido");
    assert_eq!(ctrl.kind(), MotionControlKind::ImpedanceControl);

    // tau = 25*(0.4 - 0.2) + 3*(0.0 - 0.1) + 0.5*(0.0 - 0.0) - 0.8*2.0 = 5.0 - 0.3 - 1.6 = 3.1 N·m
    let out = ctrl
        .step_safe(
            ImpedanceInput {
                target_position_rad: 0.4,
                target_velocity_radps: 0.0,
                target_acceleration_radps2: 0.0,
                measured_position_rad: 0.2,
                measured_velocity_radps: 0.1,
                measured_acceleration_radps2: 0.0,
                external_torque_nm: 2.0,
            },
            NOMINAL_CONTROL_DT_S,
            DEFAULT_MAX_JERK_RADPS3,
            &h.safety_layer,
            &mut h.safety_plane,
            1,
        )
        .expect("impedância nominal");
    assert!((out.joint_command.torque_nm - 3.1).abs() < 1e-9);

    let applied = h.execute_verified("impedance", out);
    assert!((applied - 3.1).abs() < 1e-6);

    // Veto de E-stop de hardware tem precedência irrevogável no SafetyPlane.
    h.safety_plane.trigger_estop();
    let estop_err = ctrl.step_safe(
        ImpedanceInput {
            target_position_rad: 0.4,
            target_velocity_radps: 0.0,
            target_acceleration_radps2: 0.0,
            measured_position_rad: 0.2,
            measured_velocity_radps: 0.1,
            measured_acceleration_radps2: 0.0,
            external_torque_nm: 0.0,
        },
        NOMINAL_CONTROL_DT_S,
        DEFAULT_MAX_JERK_RADPS3,
        &h.safety_layer,
        &mut h.safety_plane,
        1,
    );
    assert_eq!(
        estop_err,
        Err(MotionControlError::SafetyPlaneRejected {
            reason: SafetyRejection::HardwareEStopActive
        })
    );

    // Restaura um SafetyPlane nominal separado para validar orçamento de 1 kHz e NaN.
    let mut fresh_plane = SafetyPlane::new(limits);
    assert_eq!(
        ctrl.step_safe(
            ImpedanceInput {
                target_position_rad: 0.4,
                target_velocity_radps: 0.0,
                target_acceleration_radps2: 0.0,
                measured_position_rad: 0.2,
                measured_velocity_radps: 0.0,
                measured_acceleration_radps2: 0.0,
                external_torque_nm: f64::NAN,
            },
            NOMINAL_CONTROL_DT_S,
            DEFAULT_MAX_JERK_RADPS3,
            &h.safety_layer,
            &mut fresh_plane,
            1,
        ),
        Err(MotionControlError::NonFiniteInput)
    );
    h.assert_rejects_invalid_joint_in_executor("impedance");
    h.assert_rejects_nan_in_executor("impedance", 8);
    assert_1khz_budget(
        &mut ctrl,
        ImpedanceInput {
            target_position_rad: 0.4,
            target_velocity_radps: 0.0,
            target_acceleration_radps2: 0.0,
            measured_position_rad: 0.25,
            measured_velocity_radps: 0.05,
            measured_acceleration_radps2: 0.0,
            external_torque_nm: 1.0,
        },
        &h.safety_layer,
        &mut fresh_plane,
        200,
    );
}
