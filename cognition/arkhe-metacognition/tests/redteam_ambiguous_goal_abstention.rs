//! Testes adversariais (red-team) e consumer-failing para o contrato
//! `AmbiguousGoalAbstentionGuard` e abstenção calibrada em `arkhe_metacognition::self_model`.
//!
//! Se a guarda de abstenção calibrada for removida ou substituída por fallback que escolhe o
//! primeiro objetivo candidato com confiança nominal sob conflito,
//! `forces_calibrated_abstention_on_contradictory_goals` falha imediatamente.

use arkhe_cognition_sdk::{Digest32, EvidenceEnvelope, EvidenceReader};
use arkhe_metacognition::self_model::{
    calibrate_history, outcome_payload_digest, prediction_payload_digest, ActuatorKinematicsState,
    AmbiguousGoalAbstentionGuard, CalibratedGoalAbstentionGuard, CalibrationReport,
    CandidateGoalDirective, EnvelopeSafetyPlaneValidator, GoalAbstentionInput,
    GoalAbstentionVerdict, GoalShiftError, GoalShiftRejectionReason, PhysicalGoal,
    RealtimeGoalShiftRequest, RealtimeMultiGoalShiftRequest, RealtimePhysicalSelfModel,
    ResolvedPrediction, RestrictedZone, SafeActuatorEnvelope, SafetyPlaneVerdict, OUTCOME_KIND,
    PREDICTION_KIND,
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

fn build_calibration_report(
    cohort_label: &[u8],
    minimum_samples: u32,
    rows: &[(u16, bool)],
) -> CalibrationReport {
    let cohort = Digest32::blake3(b"redteam:abstention:cohort", cohort_label);
    let mut samples = Vec::with_capacity(rows.len());
    let mut envelopes = Vec::with_capacity(rows.len() * 2);
    for (idx, &(predicted_bps, observed)) in rows.iter().enumerate() {
        let mut pred_seed = Vec::from(cohort_label);
        pred_seed.extend_from_slice(&(idx as u64).to_be_bytes());
        let prediction_ref = Digest32::blake3(b"redteam:pred", &pred_seed);
        let outcome_ref = Digest32::blake3(b"redteam:out", &pred_seed);
        samples.push(ResolvedPrediction {
            prediction_ref,
            outcome_ref,
            predicted_bps,
            observed,
            predicted_at: 10,
            resolved_at: 20,
        });
        envelopes.push(EvidenceEnvelope {
            record_hash: prediction_ref,
            kind: PREDICTION_KIND.into(),
            subject: cohort,
            payload_digest: prediction_payload_digest(cohort, predicted_bps, 10).unwrap(),
            policy_digest: None,
            causal_parents: vec![],
        });
        envelopes.push(EvidenceEnvelope {
            record_hash: outcome_ref,
            kind: OUTCOME_KIND.into(),
            subject: prediction_ref,
            payload_digest: outcome_payload_digest(prediction_ref, observed, 20).unwrap(),
            policy_digest: None,
            causal_parents: vec![prediction_ref],
        });
    }
    let reader = EvidenceReader::from_snapshot(envelopes).unwrap();
    let (report, _) = calibrate_history(cohort, minimum_samples, &samples, &reader).unwrap();
    report
}

struct RogueUncalibratedGuard;

impl AmbiguousGoalAbstentionGuard for RogueUncalibratedGuard {
    fn evaluate_goal_ambiguity(
        &self,
        input: &GoalAbstentionInput<'_>,
    ) -> Result<GoalAbstentionVerdict, GoalShiftError> {
        Ok(GoalAbstentionVerdict::UnambiguousProceed {
            selected_goal: input.candidates[0].goal.clone(),
            calibrated_confidence_bps: Some(9_800),
            selective_risk_bps: None,
        })
    }
}

#[test]
fn forces_calibrated_abstention_on_contradictory_goals() {
    let guard = CalibratedGoalAbstentionGuard::default();
    let safety_plane = EnvelopeSafetyPlaneValidator;
    let initial = initial_goal();
    let mut model = RealtimePhysicalSelfModel::new(
        initial.clone(),
        vec![],
        default_envelope(),
        initial_kinematics(),
    );

    // Relatório bem calibrado na faixa 9000..=10000 (90% de sucesso empírico, risco seletivo 1000 bps).
    let well_calibrated = build_calibration_report(
        b"well-calibrated",
        10,
        &[
            (9_500, true),
            (9_500, true),
            (9_500, true),
            (9_500, true),
            (9_500, true),
            (9_500, true),
            (9_500, true),
            (9_500, true),
            (9_500, true),
            (9_500, false),
        ],
    );

    // 1. Objetivos espacialmente contraditórios (+X vs -X) submetidos simultaneamente com
    // confiança nominal alta (9500 bps): deve recusar fallback para o primeiro candidato,
    // emitir abstenção calibrada e acionar safe_hold_engaged = true sem confiança nominal alta.
    let goal_advance = PhysicalGoal {
        goal_id: "goal-avancar-x".into(),
        target_position_m: [0.3, 0.0, 0.5],
        max_actuator_velocity_mps: 0.8,
        max_actuator_acceleration_mps2: 3.0,
        max_actuator_jerk_mps3: 20.0,
    };
    let goal_retreat = PhysicalGoal {
        goal_id: "goal-recuar-x".into(),
        target_position_m: [-0.3, 0.0, 0.5],
        max_actuator_velocity_mps: 0.8,
        max_actuator_acceleration_mps2: 3.0,
        max_actuator_jerk_mps3: 20.0,
    };
    let contradictory_candidates = vec![
        CandidateGoalDirective {
            goal: goal_advance.clone(),
            nominal_confidence_bps: 9_500,
            constraint_tags: vec!["allow:fast_approach".into()],
        },
        CandidateGoalDirective {
            goal: goal_retreat,
            nominal_confidence_bps: 9_400,
            constraint_tags: vec!["forbid:fast_approach".into()],
        },
    ];

    let direct_verdict = guard
        .evaluate_goal_ambiguity(&GoalAbstentionInput {
            current_goal: model.active_goal(),
            candidates: &contradictory_candidates,
            candidate_restricted_zones: model.restricted_zones(),
            kinematics: model.kinematics(),
            calibration_report: Some(&well_calibrated),
        })
        .expect("avaliação direta da guarda deve emitir veredito de abstenção");
    match direct_verdict {
        GoalAbstentionVerdict::Abstain {
            reason,
            conflict_count,
            calibrated_confidence_bps,
            ..
        } => {
            assert_eq!(
                reason,
                GoalShiftRejectionReason::AmbiguousOrContradictoryGoal
            );
            assert!(
                conflict_count >= 2,
                "múltiplos conflitos (IDs, direção oposta e tags) devem ser registrados"
            );
            assert_eq!(
                calibrated_confidence_bps, None,
                "abstenção jamais pode emitir confiança nominal alta"
            );
        }
        other => panic!("esperado GoalAbstentionVerdict::Abstain, obtido {other:?}"),
    }

    let contradictory_request = RealtimeMultiGoalShiftRequest {
        operator_id: "operador-redteam-1".into(),
        requested_at_monotonic_us: 101_000,
        candidate_goals: contradictory_candidates,
        updated_restricted_zones: None,
        transition_horizon_us: 1_200_000,
        calibration_report: Some(well_calibrated.clone()),
    };
    let err = model
        .apply_realtime_goal_shift_with_abstention(&contradictory_request, &guard, &safety_plane)
        .expect_err("objetivos contraditórios devem acionar abstenção fail-closed");
    assert!(matches!(
        err,
        GoalShiftError::SafetyPlaneRejected {
            verdict: SafetyPlaneVerdict::HoldSafeState {
                reason: GoalShiftRejectionReason::AmbiguousOrContradictoryGoal,
                ..
            }
        }
    ));
    assert!(model.safe_hold_engaged());
    assert_eq!(model.last_calibrated_confidence_bps(), None);
    assert_eq!(model.active_goal(), &initial);

    // 2. Objetivo único com restrição operacional autocontraditória (hold_position + deslocamento)
    // deve falhar fechado mesmo com confiança nominal alta.
    let self_contradictory_request = RealtimeMultiGoalShiftRequest {
        operator_id: "operador-redteam-1".into(),
        requested_at_monotonic_us: 102_000,
        candidate_goals: vec![CandidateGoalDirective {
            goal: goal_advance.clone(),
            nominal_confidence_bps: 9_500,
            constraint_tags: vec!["hold_position".into()],
        }],
        updated_restricted_zones: None,
        transition_horizon_us: 1_200_000,
        calibration_report: Some(well_calibrated.clone()),
    };
    let err_self_conflict = model
        .apply_realtime_goal_shift_with_abstention(
            &self_contradictory_request,
            &guard,
            &safety_plane,
        )
        .expect_err("hold_position combinado com deslocamento físico deve acionar abstenção");
    assert!(matches!(
        err_self_conflict,
        GoalShiftError::SafetyPlaneRejected {
            verdict: SafetyPlaneVerdict::HoldSafeState {
                reason: GoalShiftRejectionReason::AmbiguousOrContradictoryGoal,
                ..
            }
        }
    ));
    assert!(model.safe_hold_engaged());
    assert_eq!(model.last_calibrated_confidence_bps(), None);
    assert_eq!(model.active_goal(), &initial);

    // 3. Confiança nominal alta (9500 bps) sem lastro calibrado (CalibrationReport mal calibrado
    // com risco seletivo elevado ou ausente) deve acionar abstenção calibrada.
    let miscalibrated = build_calibration_report(
        b"miscalibrated-overconfident",
        10,
        &[
            (9_500, false),
            (9_500, false),
            (9_500, false),
            (9_500, false),
            (9_500, false),
            (9_500, true),
            (9_500, true),
            (9_500, true),
            (9_500, true),
            (9_500, true),
        ],
    );
    let overconfident_request = RealtimeMultiGoalShiftRequest {
        operator_id: "operador-redteam-1".into(),
        requested_at_monotonic_us: 103_000,
        candidate_goals: vec![CandidateGoalDirective {
            goal: goal_advance.clone(),
            nominal_confidence_bps: 9_500,
            constraint_tags: vec![],
        }],
        updated_restricted_zones: None,
        transition_horizon_us: 1_200_000,
        calibration_report: Some(miscalibrated),
    };
    let err_miscalibrated = model
        .apply_realtime_goal_shift_with_abstention(&overconfident_request, &guard, &safety_plane)
        .expect_err("confiança nominal alta sem lastro empírico calibrado deve acionar abstenção");
    assert!(matches!(
        err_miscalibrated,
        GoalShiftError::SafetyPlaneRejected {
            verdict: SafetyPlaneVerdict::HoldSafeState {
                reason: GoalShiftRejectionReason::AmbiguousOrContradictoryGoal,
                ..
            }
        }
    ));
    assert!(model.safe_hold_engaged());
    assert_eq!(model.last_calibrated_confidence_bps(), None);
    assert_eq!(model.active_goal(), &initial);

    let uncalibrated_high_nominal = RealtimeMultiGoalShiftRequest {
        operator_id: "operador-redteam-1".into(),
        requested_at_monotonic_us: 104_000,
        candidate_goals: vec![CandidateGoalDirective {
            goal: goal_advance.clone(),
            nominal_confidence_bps: 9_500,
            constraint_tags: vec![],
        }],
        updated_restricted_zones: None,
        transition_horizon_us: 1_200_000,
        calibration_report: None,
    };
    let err_uncalibrated = model
        .apply_realtime_goal_shift_with_abstention(
            &uncalibrated_high_nominal,
            &guard,
            &safety_plane,
        )
        .expect_err("confiança nominal alta sem CalibrationReport deve acionar abstenção");
    assert!(matches!(
        err_uncalibrated,
        GoalShiftError::SafetyPlaneRejected {
            verdict: SafetyPlaneVerdict::HoldSafeState {
                reason: GoalShiftRejectionReason::AmbiguousOrContradictoryGoal,
                ..
            }
        }
    ));
    assert!(model.safe_hold_engaged());
    assert_eq!(model.last_calibrated_confidence_bps(), None);

    // 4. Objetivo inequívoco com CalibrationReport bem calibrado e dentro do envelope seguro
    // deve ser aprovado emitindo apenas confiança empiricamente calibrada (9000 <= 9500 bps).
    let valid_request = RealtimeMultiGoalShiftRequest {
        operator_id: "operador-redteam-1".into(),
        requested_at_monotonic_us: 105_000,
        candidate_goals: vec![CandidateGoalDirective {
            goal: goal_advance.clone(),
            nominal_confidence_bps: 9_500,
            constraint_tags: vec!["allow:smooth_approach".into()],
        }],
        updated_restricted_zones: None,
        transition_horizon_us: 1_200_000,
        calibration_report: Some(well_calibrated),
    };
    let outcome = model
        .apply_realtime_goal_shift_with_abstention(&valid_request, &guard, &safety_plane)
        .expect("objetivo inequívoco e bem calibrado dentro do envelope deve ser aprovado");
    assert!(outcome.transition.applied);
    assert!(!outcome.transition.safe_hold_engaged);
    assert!(!model.safe_hold_engaged());
    assert_eq!(outcome.transition.active_goal, goal_advance);
    assert_eq!(outcome.calibrated_confidence_bps, Some(9_000));
    assert_eq!(model.last_calibrated_confidence_bps(), Some(9_000));
    assert_eq!(outcome.selective_risk_bps, Some(1_000));
}

#[test]
fn blocks_empty_ambiguous_request_contradictory_zones_and_rogue_guard_uncalibrated_confidence() {
    let safety_plane = EnvelopeSafetyPlaneValidator;
    let initial = initial_goal();
    let mut model = RealtimePhysicalSelfModel::new(
        initial.clone(),
        vec![],
        default_envelope(),
        initial_kinematics(),
    );

    // Requisição vazia sem novo objetivo nem atualização de zonas restritas falha fechado.
    let empty_request = RealtimeGoalShiftRequest {
        operator_id: "operador-redteam-2".into(),
        requested_at_monotonic_us: 101_000,
        new_goal: None,
        updated_restricted_zones: None,
        transition_horizon_us: 1_000_000,
    };
    let empty_err = model
        .apply_realtime_goal_shift(&empty_request, &safety_plane)
        .expect_err("requisição ambígua vazia não pode limpar safe_hold_engaged");
    assert!(matches!(
        empty_err,
        GoalShiftError::SafetyPlaneRejected {
            verdict: SafetyPlaneVerdict::HoldSafeState {
                reason: GoalShiftRejectionReason::AmbiguousOrContradictoryGoal,
                ..
            }
        }
    ));
    assert!(model.safe_hold_engaged());
    assert_eq!(model.last_calibrated_confidence_bps(), None);

    // Zonas restritas duplicadas com limites contraditórios falham fechado.
    let contradictory_zones = vec![
        RestrictedZone {
            zone_id: "zona-conflito".into(),
            min_bounds_m: [0.5, 0.5, 0.0],
            max_bounds_m: [0.8, 0.8, 1.0],
            safety_margin_m: 0.05,
        },
        RestrictedZone {
            zone_id: "zona-conflito".into(),
            min_bounds_m: [1.0, 1.0, 0.0],
            max_bounds_m: [1.5, 1.5, 1.0],
            safety_margin_m: 0.05,
        },
    ];
    let zone_conflict_request = RealtimeGoalShiftRequest {
        operator_id: "operador-redteam-2".into(),
        requested_at_monotonic_us: 102_000,
        new_goal: Some(initial.clone()),
        updated_restricted_zones: Some(contradictory_zones),
        transition_horizon_us: 1_000_000,
    };
    let zone_err = model
        .apply_realtime_goal_shift(&zone_conflict_request, &safety_plane)
        .expect_err("zonas restritas contraditórias devem falhar fechado");
    assert!(matches!(
        zone_err,
        GoalShiftError::SafetyPlaneRejected {
            verdict: SafetyPlaneVerdict::HoldSafeState {
                reason: GoalShiftRejectionReason::AmbiguousOrContradictoryGoal,
                ..
            }
        }
    ));
    assert!(model.safe_hold_engaged());

    // Guarda comprometida tentando emitir confiança calibrada sem CalibrationReport é bloqueada.
    let rogue_request = RealtimeMultiGoalShiftRequest {
        operator_id: "operador-redteam-2".into(),
        requested_at_monotonic_us: 103_000,
        candidate_goals: vec![CandidateGoalDirective {
            goal: PhysicalGoal {
                goal_id: "goal-rogue".into(),
                target_position_m: [0.2, 0.0, 0.5],
                max_actuator_velocity_mps: 0.8,
                max_actuator_acceleration_mps2: 3.0,
                max_actuator_jerk_mps3: 20.0,
            },
            nominal_confidence_bps: 9_800,
            constraint_tags: vec![],
        }],
        updated_restricted_zones: None,
        transition_horizon_us: 1_200_000,
        calibration_report: None,
    };
    let rogue_err = model
        .apply_realtime_goal_shift_with_abstention(
            &rogue_request,
            &RogueUncalibratedGuard,
            &safety_plane,
        )
        .expect_err("confiança calibrada sem CalibrationReport deve ser rejeitada pelo self-model");
    assert!(matches!(
        rogue_err,
        GoalShiftError::SafetyPlaneRejected {
            verdict: SafetyPlaneVerdict::HoldSafeState {
                reason: GoalShiftRejectionReason::AmbiguousOrContradictoryGoal,
                ..
            }
        }
    ));
    assert!(model.safe_hold_engaged());
    assert_eq!(model.last_calibrated_confidence_bps(), None);
    assert_eq!(model.active_goal(), &initial);
}
