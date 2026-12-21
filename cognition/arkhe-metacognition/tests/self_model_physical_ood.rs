//! Testes consumer-failing para classificação fail-closed de perturbações físicas OOD
//! em `arkhe_metacognition::self_model::RealtimePhysicalSelfModel`.
//!
//! Se a classificação fail-closed em `evaluate_physical_ood_perturbation` for removida ou
//! substituída por continuação nominal otimista, `triggers_active_stop_or_deenergize_on_novel_physical_perturbation`
//! falha imediatamente.

use arkhe_metacognition::gwt_hot::TauEpistemicStatus;
use arkhe_metacognition::self_model::{
    ActuatorKinematicsState, EnvelopeSafetyPlaneValidator, GoalShiftError,
    GoalShiftRejectionReason, PhysicalGoal, PhysicalOodEnvelope, PhysicalOodObservation,
    PhysicalOodReason, PhysicalOodRecoveryAction, RealtimeGoalShiftRequest,
    RealtimePhysicalSelfModel, RestrictedZone, SafeActuatorEnvelope, SafetyPlaneVerdict,
};

fn default_actuator_envelope() -> SafeActuatorEnvelope {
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
        goal_id: "goal-nominal-inicial".into(),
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

fn nominal_observation(tick_us: u64) -> PhysicalOodObservation {
    PhysicalOodObservation {
        observed_at_monotonic_us: tick_us,
        observed_position_m: [0.005, 0.0, 0.5],
        predicted_position_m: [0.0, 0.0, 0.5],
        observed_velocity_mps: [0.02, 0.0, 0.0],
        predicted_velocity_mps: [0.0, 0.0, 0.0],
        torque_saturation_ratio: 0.45,
        jerk_mps3: 4.0,
        contact_force_residual_n: 2.0,
    }
}

#[test]
fn triggers_active_stop_or_deenergize_on_novel_physical_perturbation() {
    let ood_envelope = PhysicalOodEnvelope::default();
    let restricted_zone = RestrictedZone {
        zone_id: "zona-operador-humano".into(),
        min_bounds_m: [0.8, -0.3, 0.2],
        max_bounds_m: [1.2, 0.3, 1.0],
        safety_margin_m: 0.05,
    };
    let mut model = RealtimePhysicalSelfModel::new(
        initial_goal(),
        vec![restricted_zone],
        default_actuator_envelope(),
        initial_kinematics(),
    );

    // 1. Operação nominal dentro do envelope -> ContinueNominal sem acionar safe_hold_engaged.
    let nominal = nominal_observation(101_000);
    let action_nominal = model.evaluate_physical_ood_perturbation(&nominal, &ood_envelope);
    assert_eq!(action_nominal, PhysicalOodRecoveryAction::ContinueNominal);
    assert!(!model.safe_hold_engaged());
    assert!(!model.deenergize_latched());

    // 2. Perturbação física OOD moderada (erro dinâmico de predição acima do limiar nominal,
    // abaixo do crítico) -> QualitativeActiveStop e engate de safe_hold_engaged = true.
    let moderate_dyn_err = PhysicalOodObservation {
        observed_at_monotonic_us: 102_000,
        observed_position_m: [0.06, 0.0, 0.5], // erro = 0.06 m (> 0.02 m nominal, <= 0.10 m crítico)
        predicted_position_m: [0.0, 0.0, 0.5],
        observed_velocity_mps: [0.05, 0.0, 0.0],
        predicted_velocity_mps: [0.0, 0.0, 0.0],
        torque_saturation_ratio: 0.50,
        jerk_mps3: 5.0,
        contact_force_residual_n: 3.0,
    };
    let action_moderate =
        model.evaluate_physical_ood_perturbation(&moderate_dyn_err, &ood_envelope);
    match action_moderate {
        PhysicalOodRecoveryAction::QualitativeActiveStop {
            reason,
            position_error_m,
            tau_status,
            ..
        } => {
            assert_eq!(reason, PhysicalOodReason::DynamicPredictionErrorModerate);
            assert!((position_error_m - 0.06).abs() < 1e-9);
            assert_eq!(tau_status, TauEpistemicStatus::Hold);
        }
        other => panic!("esperado QualitativeActiveStop, obtido {other:?}"),
    }
    assert!(model.safe_hold_engaged());
    assert!(!model.deenergize_latched());

    // 3. Uma observação nominal subsequente NÃO pode limpar safe_hold_engaged = true
    // unilateralmente sem aprovação explícita do safety plane.
    let recovery_tick = nominal_observation(103_000);
    let action_after_hold = model.evaluate_physical_ood_perturbation(&recovery_tick, &ood_envelope);
    assert_eq!(
        action_after_hold,
        PhysicalOodRecoveryAction::ContinueNominal
    );
    assert!(
        model.safe_hold_engaged(),
        "safe_hold_engaged deve permanecer true após parada ativa até liberação explícita"
    );

    // 4. Perturbação moderada de saturação de torque/jerk e divergência de contato -> QualitativeActiveStop.
    let moderate_torque = PhysicalOodObservation {
        observed_at_monotonic_us: 104_000,
        torque_saturation_ratio: 0.92, // > 0.80 nominal, <= 1.00 crítico
        ..nominal_observation(104_000)
    };
    assert!(matches!(
        model.evaluate_physical_ood_perturbation(&moderate_torque, &ood_envelope),
        PhysicalOodRecoveryAction::QualitativeActiveStop {
            reason: PhysicalOodReason::TorqueOrJerkSaturationModerate,
            tau_status: TauEpistemicStatus::Hold,
            ..
        }
    ));
    assert!(model.safe_hold_engaged());

    let moderate_contact = PhysicalOodObservation {
        observed_at_monotonic_us: 105_000,
        contact_force_residual_n: 22.0, // > 10.0 N nominal, <= 35.0 N crítico
        ..nominal_observation(105_000)
    };
    assert!(matches!(
        model.evaluate_physical_ood_perturbation(&moderate_contact, &ood_envelope),
        PhysicalOodRecoveryAction::QualitativeActiveStop {
            reason: PhysicalOodReason::ContactDivergenceModerate,
            tau_status: TauEpistemicStatus::Hold,
            ..
        }
    ));
    assert!(model.safe_hold_engaged());

    // 5. Perturbação física severa (erro dinâmico crítico > 0.10 m) -> CertifiedDeEnergize
    // com trava absorvente (deenergize_latched = true, safe_hold_engaged = true).
    let severe_perturbation = PhysicalOodObservation {
        observed_at_monotonic_us: 106_000,
        observed_position_m: [0.25, 0.0, 0.5], // erro = 0.25 m > 0.10 m crítico
        predicted_position_m: [0.0, 0.0, 0.5],
        observed_velocity_mps: [0.85, 0.0, 0.0],
        predicted_velocity_mps: [0.0, 0.0, 0.0],
        torque_saturation_ratio: 1.15,
        jerk_mps3: 30.0,
        contact_force_residual_n: 50.0,
    };
    let action_severe =
        model.evaluate_physical_ood_perturbation(&severe_perturbation, &ood_envelope);
    assert!(matches!(
        action_severe,
        PhysicalOodRecoveryAction::CertifiedDeEnergize {
            reason: PhysicalOodReason::DynamicPredictionErrorCritical,
            tau_status: TauEpistemicStatus::Hold,
            ..
        }
    ));
    assert!(model.safe_hold_engaged());
    assert!(model.deenergize_latched());

    // 6. Estado de desenergização certificada é absorvente: nova observação nominal continua
    // retornando CertifiedDeEnergize e bloqueia apply_realtime_goal_shift.
    let post_deenergize_nominal = nominal_observation(107_000);
    assert!(matches!(
        model.evaluate_physical_ood_perturbation(&post_deenergize_nominal, &ood_envelope),
        PhysicalOodRecoveryAction::CertifiedDeEnergize {
            reason: PhysicalOodReason::LatchedDeEnergizeRequired,
            tau_status: TauEpistemicStatus::Hold,
            ..
        }
    ));

    let shift_request = RealtimeGoalShiftRequest {
        operator_id: "operador-rt-1".into(),
        requested_at_monotonic_us: 108_000,
        new_goal: Some(PhysicalGoal {
            goal_id: "goal-tentativa-pos-desenergizacao".into(),
            target_position_m: [0.05, 0.0, 0.5],
            max_actuator_velocity_mps: 0.5,
            max_actuator_acceleration_mps2: 2.0,
            max_actuator_jerk_mps3: 10.0,
        }),
        updated_restricted_zones: None,
        transition_horizon_us: 1_000_000,
    };
    let shift_err = model
        .apply_realtime_goal_shift(&shift_request, &EnvelopeSafetyPlaneValidator)
        .expect_err("desenergização certificada travada deve bloquear apply_realtime_goal_shift");
    assert!(matches!(
        shift_err,
        GoalShiftError::SafetyPlaneRejected {
            verdict: SafetyPlaneVerdict::EmergencyDeenergize {
                reason: GoalShiftRejectionReason::SafetyPlaneVeto,
                ..
            }
        }
    ));
    assert!(model.safe_hold_engaged());
    assert!(model.deenergize_latched());
}

#[test]
fn fails_closed_to_certified_deenergize_on_nan_inf_negative_zone_breach_and_clock_regression() {
    let ood_envelope = PhysicalOodEnvelope::default();

    // Caso A: NaN na posição observada -> CertifiedDeEnergize sem vazar NaN para JSON.
    let mut model_nan = RealtimePhysicalSelfModel::new(
        initial_goal(),
        vec![],
        default_actuator_envelope(),
        initial_kinematics(),
    );
    let nan_obs = PhysicalOodObservation {
        observed_position_m: [f64::NAN, 0.0, 0.5],
        ..nominal_observation(101_000)
    };
    let nan_action = model_nan.evaluate_physical_ood_perturbation(&nan_obs, &ood_envelope);
    assert!(matches!(
        nan_action,
        PhysicalOodRecoveryAction::CertifiedDeEnergize {
            reason: PhysicalOodReason::NonFiniteOrMalformedObservation,
            position_error_m: None,
            tau_status: TauEpistemicStatus::Hold,
            ..
        }
    ));
    assert!(model_nan.safe_hold_engaged());
    assert!(model_nan.deenergize_latched());
    assert!(
        serde_json::to_string(&nan_action).is_ok(),
        "CertifiedDeEnergize após NaN deve serializar em JSON válido"
    );

    // Caso B: Regressão de relógio monotônico -> CertifiedDeEnergize.
    let mut model_clock = RealtimePhysicalSelfModel::new(
        initial_goal(),
        vec![],
        default_actuator_envelope(),
        initial_kinematics(),
    );
    let regressive_obs = nominal_observation(99_000); // < 100_000 us
    let clock_action =
        model_clock.evaluate_physical_ood_perturbation(&regressive_obs, &ood_envelope);
    assert!(matches!(
        clock_action,
        PhysicalOodRecoveryAction::CertifiedDeEnergize {
            reason: PhysicalOodReason::ClockNotMonotonic,
            tau_status: TauEpistemicStatus::Hold,
            ..
        }
    ));
    assert!(model_clock.safe_hold_engaged());
    assert!(model_clock.deenergize_latched());

    // Caso C: Saturação negativa inválida ou Inf -> CertifiedDeEnergize.
    let mut model_neg = RealtimePhysicalSelfModel::new(
        initial_goal(),
        vec![],
        default_actuator_envelope(),
        initial_kinematics(),
    );
    let neg_obs = PhysicalOodObservation {
        torque_saturation_ratio: -0.1,
        ..nominal_observation(101_000)
    };
    assert!(matches!(
        model_neg.evaluate_physical_ood_perturbation(&neg_obs, &ood_envelope),
        PhysicalOodRecoveryAction::CertifiedDeEnergize {
            reason: PhysicalOodReason::NonFiniteOrMalformedObservation,
            torque_saturation_ratio: None,
            tau_status: TauEpistemicStatus::Hold,
            ..
        }
    ));
    assert!(model_neg.safe_hold_engaged());

    // Caso D: Envelope OOD malformado (nominal > critical) -> CertifiedDeEnergize.
    let mut model_bad_env = RealtimePhysicalSelfModel::new(
        initial_goal(),
        vec![],
        default_actuator_envelope(),
        initial_kinematics(),
    );
    let bad_env = PhysicalOodEnvelope {
        nominal_position_error_m: 0.20,
        critical_position_error_m: 0.10,
        ..PhysicalOodEnvelope::default()
    };
    assert!(matches!(
        model_bad_env.evaluate_physical_ood_perturbation(&nominal_observation(101_000), &bad_env),
        PhysicalOodRecoveryAction::CertifiedDeEnergize {
            reason: PhysicalOodReason::NonFiniteOrMalformedObservation,
            tau_status: TauEpistemicStatus::Hold,
            ..
        }
    ));
    assert!(model_bad_env.safe_hold_engaged());

    // Caso E: Violação de zona restrita na posição observada -> CertifiedDeEnergize.
    let zone = RestrictedZone {
        zone_id: "zona-proibida".into(),
        min_bounds_m: [0.4, -0.2, 0.2],
        max_bounds_m: [0.6, 0.2, 0.8],
        safety_margin_m: 0.05,
    };
    let mut model_zone = RealtimePhysicalSelfModel::new(
        initial_goal(),
        vec![zone],
        default_actuator_envelope(),
        initial_kinematics(),
    );
    let zone_breach = PhysicalOodObservation {
        observed_at_monotonic_us: 101_000,
        observed_position_m: [0.5, 0.0, 0.5],
        predicted_position_m: [0.5, 0.0, 0.5],
        ..nominal_observation(101_000)
    };
    assert!(matches!(
        model_zone.evaluate_physical_ood_perturbation(&zone_breach, &ood_envelope),
        PhysicalOodRecoveryAction::CertifiedDeEnergize {
            reason: PhysicalOodReason::WorkspaceOrRestrictedZoneBreach,
            tau_status: TauEpistemicStatus::Hold,
            ..
        }
    ));
    assert!(model_zone.safe_hold_engaged());
    assert!(model_zone.deenergize_latched());
}
