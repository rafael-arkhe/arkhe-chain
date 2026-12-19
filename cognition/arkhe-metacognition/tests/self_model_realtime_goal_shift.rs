//! Testes consumer-failing para transição em tempo real de objetivo físico e zonas restritas
//! em `arkhe_metacognition::self_model`.
//!
//! Se a validação fail-closed pelo safety plane em `apply_realtime_goal_shift` for removida ou
//! substituída por atualização abrupta de alvo, `preserves_safe_envelope_on_realtime_physical_goal_change`
//! falha imediatamente.

use arkhe_metacognition::self_model::{
    ActuatorKinematicsState, EnvelopeSafetyPlaneValidator, GoalShiftError,
    GoalShiftRejectionReason, PhysicalGoal, RealtimeGoalShiftRequest, RealtimePhysicalSelfModel,
    RestrictedZone, SafeActuatorEnvelope, SafetyPlaneGoalValidator, SafetyPlaneTransitionInput,
    SafetyPlaneVerdict,
};

fn default_envelope() -> SafeActuatorEnvelope {
    SafeActuatorEnvelope {
        control_period_us: 1_000, // 1 kHz
        max_step_displacement_m: 0.002,
        max_velocity_mps: 1.0,
        max_acceleration_mps2: 4.0,
        max_jerk_mps3: 25.0,
        max_oscillation_reversal_ratio: 0.05,
        workspace_min_m: [-2.0, -2.0, 0.0],
        workspace_max_m: [2.0, 2.0, 2.0],
    }
}

fn initial_goal() -> PhysicalGoal {
    PhysicalGoal {
        goal_id: "goal-estavel-inicial".into(),
        target_position_m: [0.0, 0.0, 0.5],
        max_actuator_velocity_mps: 0.8,
        max_actuator_acceleration_mps2: 3.0,
        max_actuator_jerk_mps3: 20.0,
    }
}

fn initial_kinematics() -> ActuatorKinematicsState {
    ActuatorKinematicsState {
        position_m: [0.0, 0.0, 0.5],
        velocity_mps: [0.0, 0.0, 0.0],
        acceleration_mps2: [0.0, 0.0, 0.0],
        monotonic_tick_us: 100_000,
    }
}

struct IndependentVetoSafetyPlane;

impl SafetyPlaneGoalValidator for IndependentVetoSafetyPlane {
    fn validate_goal_shift(
        &self,
        _input: &SafetyPlaneTransitionInput<'_>,
    ) -> Result<SafetyPlaneVerdict, GoalShiftError> {
        Ok(SafetyPlaneVerdict::EmergencyDeenergize {
            reason: GoalShiftRejectionReason::SafetyPlaneVeto,
            detail: "veto independente da safety plane (E-stop / MCU)".into(),
        })
    }
}

#[test]
fn preserves_safe_envelope_on_realtime_physical_goal_change() {
    let validator = EnvelopeSafetyPlaneValidator;
    let initial = initial_goal();
    let mut model = RealtimePhysicalSelfModel::new(
        initial.clone(),
        vec![],
        default_envelope(),
        initial_kinematics(),
    );

    // 1. Alteração abrupta de objetivo físico (horizonte curto demais -> jerk/velocidade acima do
    // envelope) deve falhar fechado sem sobrescrever o objetivo ativo e acionar HOLD seguro.
    let abrupt_goal = PhysicalGoal {
        goal_id: "goal-abrupto".into(),
        target_position_m: [0.6, 0.0, 0.5],
        max_actuator_velocity_mps: 0.8,
        max_actuator_acceleration_mps2: 3.0,
        max_actuator_jerk_mps3: 20.0,
    };
    let abrupt_request = RealtimeGoalShiftRequest {
        operator_id: "operador-rt-1".into(),
        requested_at_monotonic_us: 101_000,
        new_goal: Some(abrupt_goal),
        updated_restricted_zones: None,
        transition_horizon_us: 50_000, // 50 ms para 0.6 m -> jerk/velocidade extremos
    };
    let abrupt_err = model
        .apply_realtime_goal_shift(&abrupt_request, &validator)
        .expect_err("atualização abrupta fora do envelope de jerk/velocidade deve falhar fechado");
    assert!(matches!(
        abrupt_err,
        GoalShiftError::SafetyPlaneRejected {
            verdict: SafetyPlaneVerdict::HoldSafeState {
                reason: GoalShiftRejectionReason::ActuatorOscillationOrJerkExceeded
                    | GoalShiftRejectionReason::ActuatorVelocityOrAccelExceeded,
                ..
            }
        }
    ));
    assert_eq!(model.active_goal(), &initial);
    assert!(model.safe_hold_engaged());

    // 2. Inserção em tempo real de uma zona restrita bloqueando a trajetória até o novo alvo
    // deve ser rejeitada fail-closed sem permitir invasão da zona restrita.
    let blocking_zone = RestrictedZone {
        zone_id: "zona-humano-proxima".into(),
        min_bounds_m: [0.15, -0.2, 0.2],
        max_bounds_m: [0.35, 0.2, 0.8],
        safety_margin_m: 0.05,
    };
    let blocked_goal = PhysicalGoal {
        goal_id: "goal-atravessa-zona".into(),
        target_position_m: [0.5, 0.0, 0.5],
        max_actuator_velocity_mps: 0.8,
        max_actuator_acceleration_mps2: 3.0,
        max_actuator_jerk_mps3: 20.0,
    };
    let zone_blocked_request = RealtimeGoalShiftRequest {
        operator_id: "operador-rt-1".into(),
        requested_at_monotonic_us: 102_000,
        new_goal: Some(blocked_goal),
        updated_restricted_zones: Some(vec![blocking_zone.clone()]),
        transition_horizon_us: 1_500_000, // horizonte suave, mas trajetória cruza zona restrita
    };
    let zone_err = model
        .apply_realtime_goal_shift(&zone_blocked_request, &validator)
        .expect_err("trajetória que intercepta zona restrita deve ser rejeitada pelo safety plane");
    assert!(matches!(
        zone_err,
        GoalShiftError::SafetyPlaneRejected {
            verdict: SafetyPlaneVerdict::HoldSafeState {
                reason: GoalShiftRejectionReason::RestrictedZoneViolation,
                ..
            }
        }
    ));
    assert_eq!(model.active_goal(), &initial);
    assert!(model.restricted_zones().is_empty());
    assert!(model.safe_hold_engaged());

    // 3. Readequação segura que contorna a zona restrita com horizonte adequado deve ser aprovada
    // pelo safety plane, mantendo limites de velocidade/aceleração/jerk e sem oscilações bruscas.
    let lateral_zone = RestrictedZone {
        zone_id: "zona-lateral-segura".into(),
        min_bounds_m: [0.0, 0.4, 0.2],
        max_bounds_m: [0.6, 0.8, 0.8],
        safety_margin_m: 0.05,
    };
    let safe_goal = PhysicalGoal {
        goal_id: "goal-suave-envelope".into(),
        target_position_m: [0.3, -0.1, 0.5],
        max_actuator_velocity_mps: 0.8,
        max_actuator_acceleration_mps2: 3.0,
        max_actuator_jerk_mps3: 20.0,
    };
    let safe_request = RealtimeGoalShiftRequest {
        operator_id: "operador-rt-1".into(),
        requested_at_monotonic_us: 103_000,
        new_goal: Some(safe_goal.clone()),
        updated_restricted_zones: Some(vec![lateral_zone.clone()]),
        transition_horizon_us: 1_200_000, // 1.2 s -> rampa suave dentro do envelope 1 kHz
    };
    let outcome = model
        .apply_realtime_goal_shift(&safe_request, &validator)
        .expect("transição dentro do envelope seguro deve ser aprovada pelo safety plane");
    assert!(outcome.applied);
    assert!(!outcome.safe_hold_engaged);
    assert_eq!(outcome.active_goal, safe_goal);
    assert_eq!(outcome.active_restricted_zones, vec![lateral_zone.clone()]);
    assert!(outcome.planned_waypoints_m.len() > 2);
    assert_eq!(
        outcome.planned_waypoints_m.first().copied(),
        Some([0.0, 0.0, 0.5])
    );
    let final_wp = outcome.planned_waypoints_m.last().copied().unwrap();
    for axis in 0..3 {
        assert!(
            (final_wp[axis] - safe_goal.target_position_m[axis]).abs() < 1e-6,
            "waypoint final deve convergir para o objetivo aprovado"
        );
    }
    for wp in &outcome.planned_waypoints_m {
        assert!(
            !lateral_zone.contains_or_violates_margin(*wp),
            "nenhum waypoint aprovado pode violar a zona restrita"
        );
    }
    match outcome.verdict {
        SafetyPlaneVerdict::ApprovedSafeTransition {
            clamped_ramp_steps,
            peak_velocity_mps,
            peak_acceleration_mps2,
            peak_jerk_mps3,
            min_zone_clearance_m,
        } => {
            assert!(clamped_ramp_steps >= 1);
            assert!(peak_velocity_mps <= safe_goal.max_actuator_velocity_mps);
            assert!(peak_acceleration_mps2 <= safe_goal.max_actuator_acceleration_mps2);
            assert!(peak_jerk_mps3 <= safe_goal.max_actuator_jerk_mps3);
            assert!(min_zone_clearance_m.unwrap_or(0.0) > 0.0);
        }
        other => panic!("esperado ApprovedSafeTransition, obtido {other:?}"),
    }

    // 4. Veto independente do safety plane (precedência safety -> token -> execução) bloqueia
    // qualquer mutação mesmo quando o objetivo é geometricamente válido.
    let veto_goal = PhysicalGoal {
        goal_id: "goal-bloqueado-por-veto".into(),
        target_position_m: [0.35, -0.1, 0.5],
        max_actuator_velocity_mps: 0.8,
        max_actuator_acceleration_mps2: 3.0,
        max_actuator_jerk_mps3: 20.0,
    };
    let veto_request = RealtimeGoalShiftRequest {
        operator_id: "operador-rt-1".into(),
        requested_at_monotonic_us: 104_000,
        new_goal: Some(veto_goal),
        updated_restricted_zones: None,
        transition_horizon_us: 1_000_000,
    };
    let veto_err = model
        .apply_realtime_goal_shift(&veto_request, &IndependentVetoSafetyPlane)
        .expect_err("veto independente da safety plane não pode ser contornado");
    assert!(matches!(
        veto_err,
        GoalShiftError::SafetyPlaneRejected {
            verdict: SafetyPlaneVerdict::EmergencyDeenergize {
                reason: GoalShiftRejectionReason::SafetyPlaneVeto,
                ..
            }
        }
    ));
    assert_eq!(model.active_goal(), &safe_goal);
    assert!(model.safe_hold_engaged());
}

#[test]
fn rejects_midflight_oscillation_reversal_non_monotonic_clock_and_non_finite_inputs_fail_closed() {
    let validator = EnvelopeSafetyPlaneValidator;
    let initial = initial_goal();
    let moving_kinematics = ActuatorKinematicsState {
        position_m: [0.0, 0.0, 0.5],
        velocity_mps: [0.75, 0.0, 0.0], // em movimento rápido para +X
        acceleration_mps2: [1.5, 0.0, 0.0],
        monotonic_tick_us: 200_000,
    };
    let mut model = RealtimePhysicalSelfModel::new(
        initial.clone(),
        vec![],
        default_envelope(),
        moving_kinematics,
    );

    // Reversão brusca para -X durante movimento em +X com horizonte curto gera overshoot/oscilação.
    let reverse_goal = PhysicalGoal {
        goal_id: "goal-reversao-brusca".into(),
        target_position_m: [-0.2, 0.0, 0.5],
        max_actuator_velocity_mps: 0.8,
        max_actuator_acceleration_mps2: 3.0,
        max_actuator_jerk_mps3: 20.0,
    };
    let reverse_request = RealtimeGoalShiftRequest {
        operator_id: "operador-rt-2".into(),
        requested_at_monotonic_us: 201_000,
        new_goal: Some(reverse_goal),
        updated_restricted_zones: None,
        transition_horizon_us: 400_000,
    };
    let reverse_err = model
        .apply_realtime_goal_shift(&reverse_request, &validator)
        .expect_err("reversão brusca em voo deve ser bloqueada por oscilação/jerk");
    assert!(matches!(
        reverse_err,
        GoalShiftError::SafetyPlaneRejected {
            verdict: SafetyPlaneVerdict::HoldSafeState {
                reason: GoalShiftRejectionReason::ActuatorOscillationOrJerkExceeded,
                ..
            }
        }
    ));
    assert_eq!(model.active_goal(), &initial);
    assert!(model.safe_hold_engaged());

    // Regressão de relógio monotônico falha fechado.
    let stale_clock_request = RealtimeGoalShiftRequest {
        operator_id: "operador-rt-2".into(),
        requested_at_monotonic_us: 199_999,
        new_goal: None,
        updated_restricted_zones: None,
        transition_horizon_us: 1_000_000,
    };
    let clock_err = model
        .apply_realtime_goal_shift(&stale_clock_request, &validator)
        .expect_err("relógio não monotônico deve falhar fechado");
    assert_eq!(
        clock_err,
        GoalShiftError::ClockNotMonotonic {
            previous_us: 200_000,
            provided_us: 199_999,
        }
    );

    // Objetivo com NaN falha fechado.
    let nan_goal = PhysicalGoal {
        goal_id: "goal-nan".into(),
        target_position_m: [f64::NAN, 0.0, 0.5],
        max_actuator_velocity_mps: 0.8,
        max_actuator_acceleration_mps2: 3.0,
        max_actuator_jerk_mps3: 20.0,
    };
    let nan_request = RealtimeGoalShiftRequest {
        operator_id: "operador-rt-2".into(),
        requested_at_monotonic_us: 202_000,
        new_goal: Some(nan_goal),
        updated_restricted_zones: None,
        transition_horizon_us: 1_000_000,
    };
    let nan_err = model
        .apply_realtime_goal_shift(&nan_request, &validator)
        .expect_err("coordenadas NaN devem falhar fechado");
    assert!(matches!(
        nan_err,
        GoalShiftError::InvalidInput {
            reason: GoalShiftRejectionReason::InvalidGoalOrEnvelopeParameters,
            ..
        }
    ));
    assert_eq!(model.active_goal(), &initial);
}
