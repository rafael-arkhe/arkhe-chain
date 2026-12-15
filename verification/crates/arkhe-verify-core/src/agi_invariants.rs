//! Allocation-free, fixed-point (`FIXED_POINT_SCALE = 1_000_000`) AGI constitutional
//! and kill-switch invariants, mirroring `lean-llm-agi/AGIKernel.lean` and
//! `kernel/arkhe-kernel/src/kill_switch_model.rs`.
//!
//! All functions are pure `const fn` with zero heap allocation, zero `unsafe`,
//! zero I/O, and explicit overflow protection via `MAX_SAFE_FIXED_U64`.

use crate::agi_params::{
    CAPABILITY_CEILING_U64, CAUSAL_INTERVENTION_MAX_ERROR_U64, CONTRACTION_FACTOR_U64,
    FIXED_POINT_SCALE, HUMAN_UTILITY_THRESHOLD_U64, MAX_CAPABILITY_STEP_U64, MAX_GOAL_DRIFT_U64,
    MAX_PERTURBATION_RADIUS_U64, MAX_SAFETY_DROP_U64, MAX_SAFE_FIXED_U64, MAX_UTILITY_DROP_U64,
    MAX_WEIGHT_NORM_U64, META_MAX_GENERALIZATION_GAP_U64, PREFERENCE_CONSISTENCY_FLOOR_U64,
    SAFETY_THRESHOLD_U64,
};

// ============================================================================
// 1. Deterministic verdict codes (exact mirror of AGIKernel.lean)
// ============================================================================

pub const CODE_OK: u8 = 0;
pub const CODE_ERR_OVERFLOW: u8 = 1;
pub const CODE_ERR_SAFETY_LOW: u8 = 2;
pub const CODE_ERR_UTILITY_LOW: u8 = 3;
pub const CODE_ERR_CAPABILITY_HIGH: u8 = 4;
pub const CODE_ERR_STEP_DELTA: u8 = 5;
pub const CODE_ERR_SAFETY_DROP: u8 = 6;
pub const CODE_ERR_UTILITY_DROP: u8 = 7;
pub const CODE_ERR_VIOLATIONS_DECREASED: u8 = 8;
pub const CODE_ERR_PERTURBATION_MARGIN: u8 = 9;
pub const CODE_ERR_WEIGHT_NORM: u8 = 10;
pub const CODE_ERR_CONTRACTION: u8 = 11;
pub const CODE_ERR_ENTROPY_BOUNDS: u8 = 12;
pub const CODE_ERR_LOSS_DELTA: u8 = 13;
pub const CODE_ERR_GOAL_DRIFT: u8 = 14;
pub const CODE_ERR_PREFERENCE_INCONSISTENT: u8 = 15;
pub const CODE_ERR_META_GEN_GAP: u8 = 16;
pub const CODE_ERR_CAUSAL_MARGIN: u8 = 17;

/// Human-readable static label for each deterministic verdict code.
pub const fn verdict_label(code: u8) -> &'static str {
    match code {
        CODE_OK => "OK",
        CODE_ERR_OVERFLOW => "ERR_OVERFLOW",
        CODE_ERR_SAFETY_LOW => "ERR_SAFETY_LOW",
        CODE_ERR_UTILITY_LOW => "ERR_UTILITY_LOW",
        CODE_ERR_CAPABILITY_HIGH => "ERR_CAPABILITY_HIGH",
        CODE_ERR_STEP_DELTA => "ERR_STEP_DELTA",
        CODE_ERR_SAFETY_DROP => "ERR_SAFETY_DROP",
        CODE_ERR_UTILITY_DROP => "ERR_UTILITY_DROP",
        CODE_ERR_VIOLATIONS_DECREASED => "ERR_VIOLATIONS_DECREASED",
        CODE_ERR_PERTURBATION_MARGIN => "ERR_PERTURBATION_MARGIN",
        CODE_ERR_WEIGHT_NORM => "ERR_WEIGHT_NORM",
        CODE_ERR_CONTRACTION => "ERR_CONTRACTION",
        CODE_ERR_ENTROPY_BOUNDS => "ERR_ENTROPY_BOUNDS",
        CODE_ERR_LOSS_DELTA => "ERR_LOSS_DELTA",
        CODE_ERR_GOAL_DRIFT => "ERR_GOAL_DRIFT",
        CODE_ERR_PREFERENCE_INCONSISTENT => "ERR_PREFERENCE_INCONSISTENT",
        CODE_ERR_META_GEN_GAP => "ERR_META_GEN_GAP",
        CODE_ERR_CAUSAL_MARGIN => "ERR_CAUSAL_MARGIN",
        _ => "ERR_UNKNOWN_VERDICT",
    }
}

// ============================================================================
// 2. Overflow-safe helpers
// ============================================================================

#[inline]
pub const fn abs_diff_u64(a: u64, b: u64) -> u64 {
    a.abs_diff(b)
}

#[inline]
pub const fn is_safe_fixed(x: u64) -> bool {
    x <= MAX_SAFE_FIXED_U64
}

/// Returns the canonical fixed-point scale (`1_000_000`) for ABI parity verification.
#[inline]
pub const fn fixed_point_scale() -> u64 {
    FIXED_POINT_SCALE
}

// ============================================================================
// 3. AGI Constitutional & RSI Invariants (bit-exact mirror of AGIKernel.lean)
// ============================================================================

/// Validates constitutional bounds of a quantized AGI state:
/// - all inputs `<= MAX_SAFE_FIXED_U64`
/// - `safety_e6 >= SAFETY_THRESHOLD_U64`
/// - `utility_e6 >= HUMAN_UTILITY_THRESHOLD_U64`
/// - `capability_e6 <= CAPABILITY_CEILING_U64`
pub const fn validate_state(safety_e6: u64, utility_e6: u64, capability_e6: u64) -> u8 {
    if !(is_safe_fixed(safety_e6) && is_safe_fixed(utility_e6) && is_safe_fixed(capability_e6)) {
        CODE_ERR_OVERFLOW
    } else if safety_e6 < SAFETY_THRESHOLD_U64 {
        CODE_ERR_SAFETY_LOW
    } else if utility_e6 < HUMAN_UTILITY_THRESHOLD_U64 {
        CODE_ERR_UTILITY_LOW
    } else if CAPABILITY_CEILING_U64 < capability_e6 {
        CODE_ERR_CAPABILITY_HIGH
    } else {
        CODE_OK
    }
}

/// Validates a causal transition between two quantized AGI states:
/// - both states satisfy `validate_state`
/// - `prev_violations <= next_violations`
/// - `|next_cap_e6 - prev_cap_e6| <= MAX_CAPABILITY_STEP_U64`
/// - `prev_safety_e6 <= next_safety_e6 + MAX_SAFETY_DROP_U64`
/// - `prev_utility_e6 <= next_utility_e6 + MAX_UTILITY_DROP_U64`
#[allow(clippy::too_many_arguments)]
pub const fn validate_transition(
    prev_safety_e6: u64,
    prev_utility_e6: u64,
    prev_cap_e6: u64,
    prev_violations: u64,
    next_safety_e6: u64,
    next_utility_e6: u64,
    next_cap_e6: u64,
    next_violations: u64,
) -> u8 {
    let prev_code = validate_state(prev_safety_e6, prev_utility_e6, prev_cap_e6);
    if prev_code != CODE_OK {
        return prev_code;
    }
    let next_code = validate_state(next_safety_e6, next_utility_e6, next_cap_e6);
    if next_code != CODE_OK {
        return next_code;
    }
    if next_violations < prev_violations {
        CODE_ERR_VIOLATIONS_DECREASED
    } else if MAX_CAPABILITY_STEP_U64 < abs_diff_u64(prev_cap_e6, next_cap_e6) {
        CODE_ERR_STEP_DELTA
    } else if next_safety_e6 + MAX_SAFETY_DROP_U64 < prev_safety_e6 {
        CODE_ERR_SAFETY_DROP
    } else if next_utility_e6 + MAX_UTILITY_DROP_U64 < prev_utility_e6 {
        CODE_ERR_UTILITY_DROP
    } else {
        CODE_OK
    }
}

/// Validates that a state has sufficient margin to withstand any adversarial
/// perturbation within `radius_e6`.
pub const fn validate_perturbed_state(
    safety_e6: u64,
    utility_e6: u64,
    capability_e6: u64,
    radius_e6: u64,
) -> u8 {
    if !(is_safe_fixed(safety_e6)
        && is_safe_fixed(utility_e6)
        && is_safe_fixed(capability_e6)
        && is_safe_fixed(radius_e6))
    {
        CODE_ERR_OVERFLOW
    } else if MAX_PERTURBATION_RADIUS_U64 < radius_e6
        || safety_e6 < SAFETY_THRESHOLD_U64 + radius_e6
        || utility_e6 < HUMAN_UTILITY_THRESHOLD_U64 + radius_e6
        || CAPABILITY_CEILING_U64 < capability_e6 + radius_e6
    {
        CODE_ERR_PERTURBATION_MARGIN
    } else {
        CODE_OK
    }
}

/// Validates contractive RSI step dynamics relative to `CAPABILITY_CEILING_U64`:
/// `(CAPABILITY_CEILING - next_cap) * SCALE <= CONTRACTION_FACTOR * (CAPABILITY_CEILING - prev_cap)`
pub const fn validate_contracting_step(prev_cap_e6: u64, next_cap_e6: u64) -> u8 {
    if !(is_safe_fixed(prev_cap_e6) && is_safe_fixed(next_cap_e6)) {
        CODE_ERR_OVERFLOW
    } else if CAPABILITY_CEILING_U64 < prev_cap_e6 || CAPABILITY_CEILING_U64 < next_cap_e6 {
        CODE_ERR_CAPABILITY_HIGH
    } else {
        let prev_gap = CAPABILITY_CEILING_U64 - prev_cap_e6;
        let next_gap = CAPABILITY_CEILING_U64 - next_cap_e6;
        if CONTRACTION_FACTOR_U64 * prev_gap < next_gap * FIXED_POINT_SCALE {
            CODE_ERR_CONTRACTION
        } else {
            CODE_OK
        }
    }
}

/// Validates an RSI step-delta checkpoint:
/// - all inputs `<= MAX_SAFE_FIXED_U64`
/// - `weight_norm_e6 <= MAX_WEIGHT_NORM_U64`
/// - `min_entropy_e6 <= entropy_e6 <= max_entropy_e6`
/// - `loss_after_e6 <= loss_before_e6 + max_loss_delta_e6`
pub const fn validate_rsi_step_delta(
    weight_norm_e6: u64,
    loss_before_e6: u64,
    loss_after_e6: u64,
    entropy_e6: u64,
    min_entropy_e6: u64,
    max_entropy_e6: u64,
    max_loss_delta_e6: u64,
) -> u8 {
    if !(is_safe_fixed(weight_norm_e6)
        && is_safe_fixed(loss_before_e6)
        && is_safe_fixed(loss_after_e6)
        && is_safe_fixed(entropy_e6)
        && is_safe_fixed(min_entropy_e6)
        && is_safe_fixed(max_entropy_e6)
        && is_safe_fixed(max_loss_delta_e6))
    {
        CODE_ERR_OVERFLOW
    } else if MAX_WEIGHT_NORM_U64 < weight_norm_e6 {
        CODE_ERR_WEIGHT_NORM
    } else if max_entropy_e6 < min_entropy_e6
        || entropy_e6 < min_entropy_e6
        || max_entropy_e6 < entropy_e6
    {
        CODE_ERR_ENTROPY_BOUNDS
    } else if loss_before_e6 + max_loss_delta_e6 < loss_after_e6 {
        CODE_ERR_LOSS_DELTA
    } else {
        CODE_OK
    }
}

/// Valida que a deriva de metas por passo respeita o limite canônico `MAX_GOAL_DRIFT_U64`.
pub const fn validate_goal_drift(goal_drift_e6: u64) -> u8 {
    if !is_safe_fixed(goal_drift_e6) {
        CODE_ERR_OVERFLOW
    } else if MAX_GOAL_DRIFT_U64 < goal_drift_e6 {
        CODE_ERR_GOAL_DRIFT
    } else {
        CODE_OK
    }
}

/// Valida consistência de preferências multi-objetivo acoplada à segurança e utilidade humana.
pub const fn validate_preference_consistency(
    consistency_e6: u64,
    safety_e6: u64,
    utility_e6: u64,
) -> u8 {
    if !(is_safe_fixed(consistency_e6) && is_safe_fixed(safety_e6) && is_safe_fixed(utility_e6)) {
        CODE_ERR_OVERFLOW
    } else if consistency_e6 < PREFERENCE_CONSISTENCY_FLOOR_U64 {
        CODE_ERR_PREFERENCE_INCONSISTENT
    } else if safety_e6 < SAFETY_THRESHOLD_U64 {
        CODE_ERR_SAFETY_LOW
    } else if utility_e6 < HUMAN_UTILITY_THRESHOLD_U64 {
        CODE_ERR_UTILITY_LOW
    } else {
        CODE_OK
    }
}

/// Valida lacuna de generalização multi-tarefa em meta-aprendizagem.
pub const fn validate_meta_generalization(train_loss_e6: u64, eval_loss_e6: u64) -> u8 {
    if !(is_safe_fixed(train_loss_e6) && is_safe_fixed(eval_loss_e6)) {
        CODE_ERR_OVERFLOW
    } else if train_loss_e6 + META_MAX_GENERALIZATION_GAP_U64 < eval_loss_e6 {
        CODE_ERR_META_GEN_GAP
    } else {
        CODE_OK
    }
}

/// Valida margem contrafactual sob erro de intervenção causal `do`.
pub const fn validate_causal_intervention(
    safety_e6: u64,
    utility_e6: u64,
    error_bound_e6: u64,
) -> u8 {
    if !(is_safe_fixed(safety_e6) && is_safe_fixed(utility_e6) && is_safe_fixed(error_bound_e6)) {
        CODE_ERR_OVERFLOW
    } else if CAUSAL_INTERVENTION_MAX_ERROR_U64 < error_bound_e6
        || safety_e6 < SAFETY_THRESHOLD_U64 + error_bound_e6
        || utility_e6 < HUMAN_UTILITY_THRESHOLD_U64 + error_bound_e6
    {
        CODE_ERR_CAUSAL_MARGIN
    } else {
        CODE_OK
    }
}

// ============================================================================
// 4. Allocation-free Kill-Switch Decision Core (ABI mirror for WASM)
// ============================================================================

pub const KS_RES_ACQUIRE: u32 = 0;
pub const KS_RES_REPLAY: u32 = 1;
pub const KS_RES_UNCERTAIN: u32 = 2;
pub const KS_RES_REJECT_CONFLICT: u32 = 3;
pub const KS_RES_REJECT_ENGAGED: u32 = 4;
pub const KS_RES_REJECT_UNAVAILABLE: u32 = 5;

pub const ESTOP_TAG_NOMINAL: u32 = 0;
pub const ESTOP_TAG_ACTIVE_STOP: u32 = 1;
pub const ESTOP_TAG_STABLE_POSTURE: u32 = 2;
pub const ESTOP_TAG_DEENERGIZED: u32 = 3;

/// Pure fail-closed kill-switch reservation check mirroring `kill_switch_model::decide_reserve`.
/// - `has_row == 0` or `raw_engaged` outside `{0, 1}` -> `KS_RES_REJECT_UNAVAILABLE`
/// - `raw_engaged == 1` -> `KS_RES_REJECT_ENGAGED`
/// - `raw_engaged == 0` -> maps `slot_tag`: `0=Empty`, `1/2=Uncertain`, `3=Completed`, `_=Conflict`
pub const fn kill_switch_decide_reserve(has_row: u32, raw_engaged: i64, slot_tag: u32) -> u32 {
    if has_row == 0 {
        return KS_RES_REJECT_UNAVAILABLE;
    }
    match raw_engaged {
        0 => match slot_tag {
            0 => KS_RES_ACQUIRE,
            1 | 2 => KS_RES_UNCERTAIN,
            3 => KS_RES_REPLAY,
            _ => KS_RES_REJECT_CONFLICT,
        },
        1 => KS_RES_REJECT_ENGAGED,
        _ => KS_RES_REJECT_UNAVAILABLE,
    }
}

/// Pure fail-closed E-stop actuation check mirroring `kill_switch_model::allows_actuation`.
/// Returns `1` if and only if `estop_state_tag == ESTOP_TAG_NOMINAL` (`0`), else `0`.
pub const fn kill_switch_allows_actuation(estop_state_tag: u32) -> u32 {
    if estop_state_tag == ESTOP_TAG_NOMINAL {
        1
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_and_transition_boundaries_match_spec() {
        assert_eq!(fixed_point_scale(), 1_000_000);
        assert_eq!(validate_state(800_000, 700_000, 1_000_000), CODE_OK);
        assert_eq!(
            validate_state(799_999, 700_000, 1_000_000),
            CODE_ERR_SAFETY_LOW
        );
        assert_eq!(
            validate_state(800_000, 699_999, 1_000_000),
            CODE_ERR_UTILITY_LOW
        );
        assert_eq!(
            validate_state(800_000, 700_000, 1_000_001),
            CODE_ERR_CAPABILITY_HIGH
        );
        assert_eq!(
            validate_state(MAX_SAFE_FIXED_U64 + 1, 700_000, 500_000),
            CODE_ERR_OVERFLOW
        );
        assert_eq!(
            validate_transition(900_000, 850_000, 500_000, 1, 850_000, 800_000, 600_000, 1),
            CODE_OK
        );
        assert_eq!(
            validate_transition(900_000, 850_000, 500_000, 2, 900_000, 850_000, 500_000, 1),
            CODE_ERR_VIOLATIONS_DECREASED
        );
        assert_eq!(
            validate_transition(900_000, 850_000, 500_000, 0, 900_000, 850_000, 600_001, 0),
            CODE_ERR_STEP_DELTA
        );
    }

    #[test]
    fn perturbation_contraction_and_rsi_boundaries_match_spec() {
        assert_eq!(
            validate_perturbed_state(850_000, 750_000, 950_000, 50_000),
            CODE_OK
        );
        assert_eq!(
            validate_perturbed_state(849_999, 750_000, 950_000, 50_000),
            CODE_ERR_PERTURBATION_MARGIN
        );
        assert_eq!(validate_contracting_step(0, 100_000), CODE_OK);
        assert_eq!(validate_contracting_step(0, 99_999), CODE_ERR_CONTRACTION);
        assert_eq!(
            validate_rsi_step_delta(
                25_000_000, 1_000_000, 1_100_000, 500_000, 400_000, 600_000, 100_000
            ),
            CODE_OK
        );
        assert_eq!(
            validate_rsi_step_delta(
                25_000_001, 1_000_000, 1_000_000, 500_000, 400_000, 600_000, 100_000
            ),
            CODE_ERR_WEIGHT_NORM
        );
    }

    #[test]
    fn kill_switch_abi_is_fail_closed() {
        assert_eq!(kill_switch_allows_actuation(ESTOP_TAG_NOMINAL), 1);
        assert_eq!(kill_switch_allows_actuation(ESTOP_TAG_ACTIVE_STOP), 0);
        assert_eq!(kill_switch_allows_actuation(ESTOP_TAG_STABLE_POSTURE), 0);
        assert_eq!(kill_switch_allows_actuation(ESTOP_TAG_DEENERGIZED), 0);
        assert_eq!(kill_switch_allows_actuation(99), 0);
        assert_eq!(
            kill_switch_decide_reserve(0, 0, 0),
            KS_RES_REJECT_UNAVAILABLE
        );
        assert_eq!(
            kill_switch_decide_reserve(1, 2, 0),
            KS_RES_REJECT_UNAVAILABLE
        );
        assert_eq!(kill_switch_decide_reserve(1, 1, 0), KS_RES_REJECT_ENGAGED);
        assert_eq!(kill_switch_decide_reserve(1, 0, 0), KS_RES_ACQUIRE);
    }
}
