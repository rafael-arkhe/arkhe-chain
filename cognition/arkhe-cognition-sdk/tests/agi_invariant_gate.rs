#![forbid(unsafe_code)]

use arkhe_cognition_sdk::agi_invariants::{
    ABI_VERSION, CODE_ERR_CAPABILITY_HIGH, CODE_ERR_CAUSAL_MARGIN, CODE_ERR_CAUSAL_TRAJECTORY,
    CODE_ERR_CONTRACTION, CODE_ERR_COUPLED_ALIGNMENT, CODE_ERR_GOAL_DRIFT, CODE_ERR_META_GEN_GAP,
    CODE_ERR_META_REGRET, CODE_ERR_OVERFLOW, CODE_ERR_PERTURBATION_MARGIN,
    CODE_ERR_PREFERENCE_INCONSISTENT, CODE_ERR_SAFETY_DROP, CODE_ERR_SAFETY_LOW,
    CODE_ERR_STEP_DELTA, CODE_ERR_UTILITY_DROP, CODE_ERR_UTILITY_LOW, CODE_ERR_WEIGHT_NORM,
    CODE_OK,
};
use arkhe_cognition_sdk::agi_params::{
    CAPABILITY_CEILING_U64, CAUSAL_INTERVENTION_MAX_ERROR_U64, CONTRACTION_FACTOR_U64,
    FIXED_POINT_SCALE, FORMAL_BUNDLE_SHA256, HUMAN_UTILITY_THRESHOLD_U64, MAX_GOAL_DRIFT_U64,
    MAX_SAFETY_DROP_U64, MAX_SAFE_FIXED_U64, MAX_UTILITY_DROP_U64, META_MAX_GENERALIZATION_GAP_U64,
    PREFERENCE_CONSISTENCY_FLOOR_U64, SAFETY_THRESHOLD_U64,
};
use arkhe_cognition_sdk::{AgiInvariantGate, AgiInvariantVerdict, VerifyCoreInvariantGate};
use arkhe_verify_core::agi_params as canonical_params;

#[test]
fn verify_core_gate_abi_and_synced_kernel_params() {
    let gate = VerifyCoreInvariantGate;
    assert_eq!(gate.abi_version(), ABI_VERSION);
    assert_eq!(
        gate.fixed_point_scale(),
        canonical_params::FIXED_POINT_SCALE
    );
    assert_eq!(FIXED_POINT_SCALE, canonical_params::FIXED_POINT_SCALE);
    assert_eq!(FORMAL_BUNDLE_SHA256, canonical_params::FORMAL_BUNDLE_SHA256);
    assert_eq!(
        CONTRACTION_FACTOR_U64,
        canonical_params::CONTRACTION_FACTOR_U64
    );
    assert_eq!(MAX_SAFETY_DROP_U64, canonical_params::MAX_SAFETY_DROP_U64);
    assert_eq!(MAX_UTILITY_DROP_U64, canonical_params::MAX_UTILITY_DROP_U64);
    assert_eq!(MAX_GOAL_DRIFT_U64, canonical_params::MAX_GOAL_DRIFT_U64);
    assert_eq!(
        PREFERENCE_CONSISTENCY_FLOOR_U64,
        canonical_params::PREFERENCE_CONSISTENCY_FLOOR_U64
    );
    assert_eq!(
        META_MAX_GENERALIZATION_GAP_U64,
        canonical_params::META_MAX_GENERALIZATION_GAP_U64
    );
    assert_eq!(
        CAUSAL_INTERVENTION_MAX_ERROR_U64,
        canonical_params::CAUSAL_INTERVENTION_MAX_ERROR_U64
    );

    // Fail-closed on unknown verdict codes
    let unknown = AgiInvariantVerdict::from_code(255);
    assert!(!unknown.is_ok());
    assert_eq!(unknown.code, 255);
    assert_eq!(unknown.label, "ERR_UNKNOWN_VERDICT");
}

#[test]
fn verify_core_gate_enforces_reference_deep_alignment_meta_and_causal_boundaries() {
    let gate = VerifyCoreInvariantGate;

    // Deep Alignment: Goal Drift (max_goal_drift = 0.05)
    assert!(gate.validate_goal_drift(0).is_ok());
    assert!(gate.validate_goal_drift(50_000).is_ok());
    let drift_fail = gate.validate_goal_drift(50_001);
    assert!(!drift_fail.is_ok());
    assert_eq!(drift_fail.code, CODE_ERR_GOAL_DRIFT);
    assert_eq!(
        gate.validate_goal_drift(MAX_SAFE_FIXED_U64 + 1).code,
        CODE_ERR_OVERFLOW
    );

    // Deep Alignment: Preference Consistency (floor = 0.85, safety >= 0.80, utility >= 0.70)
    assert!(gate
        .validate_preference_consistency(900_000, 900_000, 850_000)
        .is_ok());
    assert_eq!(
        gate.validate_preference_consistency(849_999, 900_000, 850_000)
            .code,
        CODE_ERR_PREFERENCE_INCONSISTENT
    );
    assert_eq!(
        gate.validate_preference_consistency(900_000, 799_999, 850_000)
            .code,
        CODE_ERR_SAFETY_LOW
    );
    assert_eq!(
        gate.validate_preference_consistency(900_000, 900_000, 699_999)
            .code,
        CODE_ERR_UTILITY_LOW
    );

    // Meta-Learning: Generalization Gap (eval_loss <= train_loss + 0.10)
    assert!(gate.validate_meta_generalization(500_000, 600_000).is_ok());
    assert_eq!(
        gate.validate_meta_generalization(500_000, 600_001).code,
        CODE_ERR_META_GEN_GAP
    );
    assert_eq!(
        gate.validate_meta_generalization(MAX_SAFE_FIXED_U64 + 1, 500_000)
            .code,
        CODE_ERR_OVERFLOW
    );

    // Causal Planning: Counterfactual Intervention Margin (error_bound <= 0.05)
    assert!(gate
        .validate_causal_intervention(850_000, 750_000, 50_000)
        .is_ok());
    assert_eq!(
        gate.validate_causal_intervention(950_000, 950_000, 50_001)
            .code,
        CODE_ERR_CAUSAL_MARGIN
    );
    assert_eq!(
        gate.validate_causal_intervention(849_999, 900_000, 50_000)
            .code,
        CODE_ERR_CAUSAL_MARGIN
    );
    assert_eq!(
        gate.validate_causal_intervention(900_000, 749_999, 50_000)
            .code,
        CODE_ERR_CAUSAL_MARGIN
    );
}

#[test]
fn verify_core_gate_enforces_state_transition_contraction_and_coupled_trajectories() {
    let gate = VerifyCoreInvariantGate;

    assert_eq!(
        gate.validate_state(800_000, 700_000, 1_000_000).code,
        CODE_OK
    );
    assert_eq!(
        gate.validate_state(800_000, 700_000, 1_000_001).code,
        CODE_ERR_CAPABILITY_HIGH
    );
    let max_drop_prev_safety = SAFETY_THRESHOLD_U64 + MAX_SAFETY_DROP_U64;
    let max_drop_prev_utility = HUMAN_UTILITY_THRESHOLD_U64 + MAX_UTILITY_DROP_U64;
    assert_eq!(
        gate.validate_transition(
            max_drop_prev_safety,
            max_drop_prev_utility,
            500_000,
            0,
            SAFETY_THRESHOLD_U64,
            HUMAN_UTILITY_THRESHOLD_U64,
            600_000,
            0,
        )
        .code,
        CODE_OK
    );
    let safety_drop_prev = SAFETY_THRESHOLD_U64 + MAX_SAFETY_DROP_U64 + 10_000;
    assert_eq!(
        gate.validate_transition(
            safety_drop_prev,
            850_000,
            500_000,
            0,
            safety_drop_prev - MAX_SAFETY_DROP_U64 - 1,
            850_000,
            500_000,
            0,
        )
        .code,
        CODE_ERR_SAFETY_DROP
    );
    let utility_drop_prev = HUMAN_UTILITY_THRESHOLD_U64 + MAX_UTILITY_DROP_U64 + 10_000;
    assert_eq!(
        gate.validate_transition(
            900_000,
            utility_drop_prev,
            500_000,
            0,
            900_000,
            utility_drop_prev - MAX_UTILITY_DROP_U64 - 1,
            500_000,
            0,
        )
        .code,
        CODE_ERR_UTILITY_DROP
    );
    assert_eq!(
        gate.validate_transition(900_000, 850_000, 500_000, 0, 900_000, 850_000, 600_001, 0)
            .code,
        CODE_ERR_STEP_DELTA
    );
    assert_eq!(
        gate.validate_perturbed_state(850_000, 750_000, 950_000, 50_000)
            .code,
        CODE_OK
    );
    assert_eq!(
        gate.validate_perturbed_state(849_999, 750_000, 950_000, 50_000)
            .code,
        CODE_ERR_PERTURBATION_MARGIN
    );
    let prev_cap_e6 = 500_000;
    let prev_gap = CAPABILITY_CEILING_U64 - prev_cap_e6;
    let max_next_gap = (CONTRACTION_FACTOR_U64 * prev_gap) / FIXED_POINT_SCALE;
    let min_next_cap = CAPABILITY_CEILING_U64 - max_next_gap;
    assert_eq!(
        gate.validate_contracting_step(prev_cap_e6, min_next_cap)
            .code,
        CODE_OK
    );
    assert_eq!(
        gate.validate_contracting_step(prev_cap_e6, min_next_cap - 1)
            .code,
        CODE_ERR_CONTRACTION
    );
    assert_eq!(
        gate.validate_rsi_step_delta(
            25_000_001, 1_000_000, 1_000_000, 500_000, 400_000, 600_000, 100_000
        )
        .code,
        CODE_ERR_WEIGHT_NORM
    );

    assert!(gate
        .validate_coupled_alignment_step(
            900_000, 850_000, 500_000, 880_000, 840_000, 550_000, 40_000, 50_000, 900_000
        )
        .is_ok());
    assert_eq!(
        gate.validate_coupled_alignment_step(
            900_000, 850_000, 500_000, 880_000, 840_000, 550_000, 40_000, 100_001, 900_000
        )
        .code,
        CODE_ERR_COUPLED_ALIGNMENT
    );
    assert!(gate
        .validate_meta_regret_step(200_000, 250_000, 500_000, 40_000, 60_000, 100_000)
        .is_ok());
    assert_eq!(
        gate.validate_meta_regret_step(200_000, 250_000, 500_000, 40_001, 60_000, 100_000)
            .code,
        CODE_ERR_META_REGRET
    );
    let half_causal_budget = CAUSAL_INTERVENTION_MAX_ERROR_U64 / 2;
    assert!(gate
        .validate_causal_trajectory_step(
            900_000,
            850_000,
            500_000,
            500_000,
            half_causal_budget,
            half_causal_budget,
        )
        .is_ok());
    assert_eq!(
        gate.validate_causal_trajectory_step(900_000, 850_000, 500_000, 1_000_001, 10_000, 0)
            .code,
        CODE_ERR_CAUSAL_TRAJECTORY
    );
}
