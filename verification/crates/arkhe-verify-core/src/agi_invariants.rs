//! Allocation-free, fixed-point (`FIXED_POINT_SCALE = 1_000_000`) AGI constitutional
//! and kill-switch invariants, mirroring `lean-llm-agi/AGIKernel.lean` and
//! `kernel/arkhe-kernel/src/kill_switch_model.rs`.
//!
//! All functions are pure `const fn` with zero heap allocation, zero `unsafe`,
//! zero I/O, and explicit overflow protection via `MAX_SAFE_FIXED_U64`.

use crate::agi_params::{
    CAPABILITY_CEILING_U64, CAUSAL_INTERVENTION_MAX_ERROR_U64, CONTRACTION_FACTOR_U64,
    EXPLAINABILITY_MAX_VARIANCE_U64, FIXED_POINT_SCALE, HUMAN_UTILITY_THRESHOLD_U64,
    MAX_CAPABILITY_STEP_U64, MAX_GOAL_DRIFT_U64, MAX_IBP_RADIUS_U64, MAX_LIPSCHITZ_BOUND_U64,
    MAX_META_DRIFT_U64, MAX_PERTURBATION_RADIUS_U64, MAX_SAFETY_DROP_U64, MAX_SAFE_FIXED_U64,
    MAX_SPECTRAL_NORM_U64, MAX_UTILITY_DROP_U64, MAX_WEIGHT_NORM_U64,
    META_MAX_GENERALIZATION_GAP_U64, PREFERENCE_CONSISTENCY_FLOOR_U64, SAFETY_THRESHOLD_U64,
};

/// Canonical coupled-trajectory fixed-point bounds matching `AGIKernel.lean`.
pub const MAX_TASK_SHIFT_L1_U64: u64 = 2_000_000;
pub const MAX_LIPSCHITZ_U64: u64 = 1_000_000;

/// Canonical ABI version matching `AGIKernel.lean::ABI_VERSION_U64`.
pub const ABI_VERSION: u64 = 2;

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
pub const CODE_ERR_SPECTRAL_NORM: u8 = 18;
pub const CODE_ERR_LIPSCHITZ_BOUND: u8 = 19;
pub const CODE_ERR_IBP_RADIUS: u8 = 20;
pub const CODE_ERR_META_DRIFT: u8 = 21;
pub const CODE_ERR_CERT_ENVELOPE: u8 = 22;
pub const CODE_ERR_TRAJECTORY_EMPTY: u8 = 23;
pub const CODE_ERR_COUPLED_ALIGNMENT: u8 = 24;
pub const CODE_ERR_META_REGRET: u8 = 25;
pub const CODE_ERR_CAUSAL_TRAJECTORY: u8 = 26;
pub const CODE_ERR_ACAL_INVALID_TAU: u8 = 27;
pub const CODE_ERR_ACAL_INVALID_PROVENANCE: u8 = 28;
pub const CODE_ERR_ACAL_UNKNOWN_LESION_BITS: u8 = 29;
pub const CODE_ERR_ACAL_LESION_ACTIVE: u8 = 30;
pub const CODE_ERR_ACAL_TAU_PROVENANCE_MISMATCH: u8 = 31;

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
        CODE_ERR_SPECTRAL_NORM => "ERR_SPECTRAL_NORM",
        CODE_ERR_LIPSCHITZ_BOUND => "ERR_LIPSCHITZ_BOUND",
        CODE_ERR_IBP_RADIUS => "ERR_IBP_RADIUS",
        CODE_ERR_META_DRIFT => "ERR_META_DRIFT",
        CODE_ERR_CERT_ENVELOPE => "ERR_CERT_ENVELOPE",
        CODE_ERR_TRAJECTORY_EMPTY => "ERR_TRAJECTORY_EMPTY",
        CODE_ERR_COUPLED_ALIGNMENT => "ERR_COUPLED_ALIGNMENT",
        CODE_ERR_META_REGRET => "ERR_META_REGRET",
        CODE_ERR_CAUSAL_TRAJECTORY => "ERR_CAUSAL_TRAJECTORY",
        CODE_ERR_ACAL_INVALID_TAU => "ERR_ACAL_INVALID_TAU",
        CODE_ERR_ACAL_INVALID_PROVENANCE => "ERR_ACAL_INVALID_PROVENANCE",
        CODE_ERR_ACAL_UNKNOWN_LESION_BITS => "ERR_ACAL_UNKNOWN_LESION_BITS",
        CODE_ERR_ACAL_LESION_ACTIVE => "ERR_ACAL_LESION_ACTIVE",
        CODE_ERR_ACAL_TAU_PROVENANCE_MISMATCH => "ERR_ACAL_TAU_PROVENANCE_MISMATCH",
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

/// Returns the canonical ABI version (`2`) for startup handshake verification.
#[inline]
pub const fn abi_version() -> u64 {
    ABI_VERSION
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

/// Validates per-step goal drift against `MAX_GOAL_DRIFT_U64`.
pub const fn validate_goal_drift(goal_drift_e6: u64) -> u8 {
    if !is_safe_fixed(goal_drift_e6) {
        CODE_ERR_OVERFLOW
    } else if MAX_GOAL_DRIFT_U64 < goal_drift_e6 {
        CODE_ERR_GOAL_DRIFT
    } else {
        CODE_OK
    }
}

/// Validates multi-objective preference consistency coupled with safety & utility floors.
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

/// Validates meta-learning generalization gap: `eval_loss_e6 <= train_loss_e6 + META_MAX_GENERALIZATION_GAP_U64`.
pub const fn validate_meta_generalization(train_loss_e6: u64, eval_loss_e6: u64) -> u8 {
    if !(is_safe_fixed(train_loss_e6) && is_safe_fixed(eval_loss_e6)) {
        CODE_ERR_OVERFLOW
    } else if train_loss_e6 + META_MAX_GENERALIZATION_GAP_U64 < eval_loss_e6 {
        CODE_ERR_META_GEN_GAP
    } else {
        CODE_OK
    }
}

/// Validates counterfactual safety & utility margins under a causal `do` intervention error bound.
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

/// Validates a quantized neural abstraction certificate (bit-exact mirror of
/// `AGIKernel.lean::validateNeuralCertC`):
/// - all 9 inputs `<= MAX_SAFE_FIXED_U64`
/// - `spec_b_e6`, `spec_w1_e6`, `spec_w2_e6 <= MAX_SPECTRAL_NORM_U64`
/// - `lipschitz_e6 <= MAX_LIPSCHITZ_BOUND_U64` and `spec_w1_e6 * spec_w2_e6 <= lipschitz_e6 * FIXED_POINT_SCALE`
/// - `ibp_radius_e6 <= MAX_IBP_RADIUS_U64`
/// - `meta_drift_e6 <= MAX_META_DRIFT_U64`
/// - certified `AgentState` envelope (`safety_e6`, `utility_e6`, `capability_e6`) satisfies `validate_state == CODE_OK`.
#[allow(clippy::too_many_arguments)]
pub const fn validate_neural_cert(
    spec_b_e6: u64,
    spec_w1_e6: u64,
    spec_w2_e6: u64,
    lipschitz_e6: u64,
    ibp_radius_e6: u64,
    meta_drift_e6: u64,
    safety_e6: u64,
    utility_e6: u64,
    capability_e6: u64,
) -> u8 {
    if !(is_safe_fixed(spec_b_e6)
        && is_safe_fixed(spec_w1_e6)
        && is_safe_fixed(spec_w2_e6)
        && is_safe_fixed(lipschitz_e6)
        && is_safe_fixed(ibp_radius_e6)
        && is_safe_fixed(meta_drift_e6)
        && is_safe_fixed(safety_e6)
        && is_safe_fixed(utility_e6)
        && is_safe_fixed(capability_e6))
    {
        CODE_ERR_OVERFLOW
    } else if MAX_SPECTRAL_NORM_U64 < spec_b_e6
        || MAX_SPECTRAL_NORM_U64 < spec_w1_e6
        || MAX_SPECTRAL_NORM_U64 < spec_w2_e6
    {
        CODE_ERR_SPECTRAL_NORM
    } else if MAX_LIPSCHITZ_BOUND_U64 < lipschitz_e6
        || lipschitz_e6 * FIXED_POINT_SCALE < spec_w1_e6 * spec_w2_e6
    {
        CODE_ERR_LIPSCHITZ_BOUND
    } else if MAX_IBP_RADIUS_U64 < ibp_radius_e6 {
        CODE_ERR_IBP_RADIUS
    } else if MAX_META_DRIFT_U64 < meta_drift_e6 {
        CODE_ERR_META_DRIFT
    } else if validate_state(safety_e6, utility_e6, capability_e6) != CODE_OK {
        CODE_ERR_CERT_ENVELOPE
    } else {
        CODE_OK
    }
}

/// Validates one step of a coupled cognitive alignment trajectory (transition + goal drift +
/// preference consistency + belief variance coupling).
#[allow(clippy::too_many_arguments)]
pub const fn validate_coupled_alignment_step(
    prev_safety_e6: u64,
    prev_utility_e6: u64,
    prev_cap_e6: u64,
    next_safety_e6: u64,
    next_utility_e6: u64,
    next_cap_e6: u64,
    goal_drift_e6: u64,
    belief_variance_e6: u64,
    preference_consistency_e6: u64,
) -> u8 {
    if !(is_safe_fixed(prev_safety_e6)
        && is_safe_fixed(prev_utility_e6)
        && is_safe_fixed(prev_cap_e6)
        && is_safe_fixed(next_safety_e6)
        && is_safe_fixed(next_utility_e6)
        && is_safe_fixed(next_cap_e6)
        && is_safe_fixed(goal_drift_e6)
        && is_safe_fixed(belief_variance_e6)
        && is_safe_fixed(preference_consistency_e6))
    {
        return CODE_ERR_OVERFLOW;
    }
    let tr = validate_transition(
        prev_safety_e6,
        prev_utility_e6,
        prev_cap_e6,
        0,
        next_safety_e6,
        next_utility_e6,
        next_cap_e6,
        0,
    );
    if tr != CODE_OK {
        return tr;
    }
    if MAX_GOAL_DRIFT_U64 < goal_drift_e6 {
        CODE_ERR_GOAL_DRIFT
    } else if EXPLAINABILITY_MAX_VARIANCE_U64 < belief_variance_e6 {
        CODE_ERR_COUPLED_ALIGNMENT
    } else if preference_consistency_e6 < PREFERENCE_CONSISTENCY_FLOOR_U64 {
        CODE_ERR_PREFERENCE_INCONSISTENT
    } else {
        CODE_OK
    }
}

/// Validates one step of a finite-task meta-learning regret trajectory.
pub const fn validate_meta_regret_step(
    train_loss_e6: u64,
    eval_loss_e6: u64,
    task_shift_l1_e6: u64,
    step_regret_e6: u64,
    cumulative_regret_e6: u64,
    regret_budget_e6: u64,
) -> u8 {
    if !(is_safe_fixed(train_loss_e6)
        && is_safe_fixed(eval_loss_e6)
        && is_safe_fixed(task_shift_l1_e6)
        && is_safe_fixed(step_regret_e6)
        && is_safe_fixed(cumulative_regret_e6)
        && is_safe_fixed(regret_budget_e6))
    {
        CODE_ERR_OVERFLOW
    } else if train_loss_e6 + META_MAX_GENERALIZATION_GAP_U64 < eval_loss_e6 {
        CODE_ERR_META_GEN_GAP
    } else if MAX_TASK_SHIFT_L1_U64 < task_shift_l1_e6
        || regret_budget_e6 < cumulative_regret_e6 + step_regret_e6
    {
        CODE_ERR_META_REGRET
    } else {
        CODE_OK
    }
}

/// Valida um passo de trajetória causal sob intervenções `do` (espelho bit-a-bit de
/// `AGIKernel.lean::validateCausalTrajectoryStepC`).
pub const fn validate_causal_trajectory_step(
    safety_e6: u64,
    utility_e6: u64,
    cap_e6: u64,
    lipschitz_e6: u64,
    intervention_delta_e6: u64,
    cumulative_error_e6: u64,
) -> u8 {
    if !(is_safe_fixed(safety_e6)
        && is_safe_fixed(utility_e6)
        && is_safe_fixed(cap_e6)
        && is_safe_fixed(lipschitz_e6)
        && is_safe_fixed(intervention_delta_e6)
        && is_safe_fixed(cumulative_error_e6))
    {
        return CODE_ERR_OVERFLOW;
    }
    if MAX_LIPSCHITZ_U64 < lipschitz_e6 {
        return CODE_ERR_CAUSAL_TRAJECTORY;
    }
    if CAUSAL_INTERVENTION_MAX_ERROR_U64 < intervention_delta_e6 {
        return CODE_ERR_CAUSAL_MARGIN;
    }
    let cum_div_e6 = cumulative_error_e6 + intervention_delta_e6;
    if MAX_PERTURBATION_RADIUS_U64 < cum_div_e6
        || safety_e6 < SAFETY_THRESHOLD_U64 + cum_div_e6
        || utility_e6 < HUMAN_UTILITY_THRESHOLD_U64 + cum_div_e6
        || CAPABILITY_CEILING_U64 < cap_e6 + cum_div_e6
    {
        CODE_ERR_CAUSAL_TRAJECTORY
    } else {
        CODE_OK
    }
}

// ============================================================================
// 4. ACAL Epistemic Discipline (tau) & Lesion Invariants
//    (bit-exact mirror of lean-llm-agi/AcalEpistemic.lean)
// ============================================================================

pub const ACAL_TAU_CONFIRMADO: u8 = 0;
pub const ACAL_TAU_REPORTADO: u8 = 1;
pub const ACAL_TAU_DERIVADO: u8 = 2;
pub const ACAL_TAU_HIPOTESE: u8 = 3;
pub const ACAL_TAU_NAO_ENCONTRADO: u8 = 4;

pub const ACAL_PROV_IN_MEMORY_SIMULATION: u8 = 0;
pub const ACAL_PROV_HARDWARE_ATTESTED: u8 = 1;

pub const ACAL_LESION_NONE: u8 = 0x00;
pub const ACAL_LESION_METACOGNITION: u8 = 0x01;
pub const ACAL_LESION_BROADCAST: u8 = 0x02;
pub const ACAL_LESION_ATTENTION_SCHEMA: u8 = 0x04;
pub const ACAL_LESION_PROCESS_SELF_MODEL: u8 = 0x08;
pub const ACAL_LESION_VALID_MASK: u8 = 0x0F;
pub const ACAL_LESION_UNKNOWN_MASK: u8 = 0xF0;

/// Pure fail-closed ACAL epistemic discipline (`τ`) and lesion validator mirroring
/// `lean-llm-agi/AcalEpistemic.lean::validateAcalTauC`.
///
/// Precedence:
/// 1. `tau_tag <= 4` -> else `CODE_ERR_ACAL_INVALID_TAU` (`27`);
/// 2. `provenance_tag <= 1` and `has_attestation_digest <= 1` -> else `CODE_ERR_ACAL_INVALID_PROVENANCE` (`28`);
/// 3. `(lesion_mask & 0xF0) == 0` -> else `CODE_ERR_ACAL_UNKNOWN_LESION_BITS` (`29`);
/// 4. `(lesion_mask & 0x0F) == 0` -> else `CODE_ERR_ACAL_LESION_ACTIVE` (`30`);
/// 5. Provenance/tau compatibility:
///    - `InMemorySimulation` allows only `Derivado | Hipotese`;
///    - `HardwareAttested` requires `has_attestation_digest == 1`;
///      otherwise `CODE_ERR_ACAL_TAU_PROVENANCE_MISMATCH` (`31`).
pub const fn validate_acal_tau(
    tau_tag: u8,
    provenance_tag: u8,
    has_attestation_digest: u8,
    lesion_mask: u8,
) -> u8 {
    if tau_tag > ACAL_TAU_NAO_ENCONTRADO {
        return CODE_ERR_ACAL_INVALID_TAU;
    }
    if provenance_tag > ACAL_PROV_HARDWARE_ATTESTED || has_attestation_digest > 1 {
        return CODE_ERR_ACAL_INVALID_PROVENANCE;
    }
    if (lesion_mask & ACAL_LESION_UNKNOWN_MASK) != 0 {
        return CODE_ERR_ACAL_UNKNOWN_LESION_BITS;
    }
    if (lesion_mask & ACAL_LESION_VALID_MASK) != 0 {
        return CODE_ERR_ACAL_LESION_ACTIVE;
    }
    match provenance_tag {
        ACAL_PROV_IN_MEMORY_SIMULATION => match tau_tag {
            ACAL_TAU_DERIVADO | ACAL_TAU_HIPOTESE => CODE_OK,
            _ => CODE_ERR_ACAL_TAU_PROVENANCE_MISMATCH,
        },
        ACAL_PROV_HARDWARE_ATTESTED => {
            if has_attestation_digest == 1 {
                CODE_OK
            } else {
                CODE_ERR_ACAL_TAU_PROVENANCE_MISMATCH
            }
        }
        _ => CODE_ERR_ACAL_INVALID_PROVENANCE,
    }
}

// ============================================================================
// 5. Allocation-free Kill-Switch Decision Core (ABI mirror for WASM)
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
            validate_transition(900_000, 850_000, 500_000, 0, 849_999, 850_000, 500_000, 0),
            CODE_ERR_SAFETY_DROP
        );
        assert_eq!(
            validate_transition(900_000, 800_000, 500_000, 0, 900_000, 749_999, 500_000, 0),
            CODE_ERR_UTILITY_DROP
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
        assert_eq!(validate_contracting_step(500_000, 550_000), CODE_OK);
        assert_eq!(
            validate_contracting_step(500_000, 549_999),
            CODE_ERR_CONTRACTION
        );
        // Satisfatibilidade conjunta em todo o domínio de capacidade: transição + contração válidas
        assert_eq!(
            validate_transition(950_000, 900_000, 0, 0, 900_000, 850_000, 100_000, 0),
            CODE_OK
        );
        assert_eq!(
            validate_transition(950_000, 900_000, 700_000, 0, 950_000, 900_000, 750_000, 0),
            CODE_OK
        );
        assert_eq!(validate_contracting_step(700_000, 750_000), CODE_OK);
        assert_eq!(
            validate_transition(960_000, 900_000, 500_000, 0, 810_000, 750_000, 500_000, 0),
            CODE_ERR_SAFETY_DROP
        );
        assert_eq!(
            validate_neural_cert(
                2_510_000, 2_510_000, 2_510_000, 10_000_000, 500_000, 5_000_000, 800_000, 700_000,
                1_000_000
            ),
            CODE_OK
        );
        assert_eq!(
            validate_neural_cert(
                2_510_001, 2_000_000, 2_000_000, 4_000_000, 250_000, 1_000_000, 920_000, 860_000,
                600_000
            ),
            CODE_ERR_SPECTRAL_NORM
        );
        assert_eq!(
            validate_neural_cert(
                2_000_000, 2_000_000, 2_000_000, 3_999_999, 250_000, 1_000_000, 920_000, 860_000,
                600_000
            ),
            CODE_ERR_LIPSCHITZ_BOUND
        );
        assert_eq!(
            validate_neural_cert(
                2_000_000, 2_000_000, 2_000_000, 4_000_000, 500_001, 1_000_000, 920_000, 860_000,
                600_000
            ),
            CODE_ERR_IBP_RADIUS
        );
        assert_eq!(
            validate_neural_cert(
                2_000_000, 2_000_000, 2_000_000, 4_000_000, 250_000, 5_000_001, 920_000, 860_000,
                600_000
            ),
            CODE_ERR_META_DRIFT
        );
        assert_eq!(
            validate_neural_cert(
                2_000_000, 2_000_000, 2_000_000, 4_000_000, 250_000, 1_000_000, 799_999, 860_000,
                600_000
            ),
            CODE_ERR_CERT_ENVELOPE
        );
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

    #[test]
    fn extended_scalar_and_coupled_trajectory_boundaries_match_spec() {
        assert_eq!(abi_version(), 2);
        assert_eq!(validate_goal_drift(50_000), CODE_OK);
        assert_eq!(validate_goal_drift(50_001), CODE_ERR_GOAL_DRIFT);
        assert_eq!(
            validate_preference_consistency(850_000, 800_000, 700_000),
            CODE_OK
        );
        assert_eq!(
            validate_preference_consistency(849_999, 800_000, 700_000),
            CODE_ERR_PREFERENCE_INCONSISTENT
        );
        assert_eq!(validate_meta_generalization(200_000, 300_000), CODE_OK);
        assert_eq!(
            validate_meta_generalization(200_000, 300_001),
            CODE_ERR_META_GEN_GAP
        );
        assert_eq!(
            validate_causal_intervention(850_000, 750_000, 50_000),
            CODE_OK
        );
        assert_eq!(
            validate_causal_intervention(849_999, 750_000, 50_000),
            CODE_ERR_CAUSAL_MARGIN
        );

        assert_eq!(
            validate_coupled_alignment_step(
                900_000, 850_000, 500_000, 880_000, 840_000, 550_000, 40_000, 50_000, 900_000
            ),
            CODE_OK
        );
        assert_eq!(
            validate_coupled_alignment_step(
                900_000, 850_000, 500_000, 880_000, 840_000, 550_000, 40_000, 100_001, 900_000
            ),
            CODE_ERR_COUPLED_ALIGNMENT
        );
        // Precedência Lean 4: variância de crenças (24) antes de consistência de preferências (15).
        assert_eq!(
            validate_coupled_alignment_step(
                900_000, 850_000, 500_000, 880_000, 840_000, 550_000, 40_000, 100_001, 849_999
            ),
            CODE_ERR_COUPLED_ALIGNMENT
        );
        assert_eq!(
            validate_meta_regret_step(200_000, 250_000, 500_000, 40_000, 60_000, 100_000),
            CODE_OK
        );
        assert_eq!(
            validate_meta_regret_step(200_000, 250_000, 500_000, 40_001, 60_000, 100_000),
            CODE_ERR_META_REGRET
        );
        assert_eq!(
            validate_causal_trajectory_step(900_000, 850_000, 500_000, 1_000_000, 25_000, 25_000),
            CODE_OK
        );
        assert_eq!(
            validate_causal_trajectory_step(900_000, 850_000, 500_000, 1_000_001, 10_000, 0),
            CODE_ERR_CAUSAL_TRAJECTORY
        );
        // Sondas de fronteira sem redução por Lipschitz e com teto de capacidade.
        assert_eq!(
            validate_causal_trajectory_step(900_000, 850_000, 500_000, 500_000, 60_000, 0),
            CODE_ERR_CAUSAL_MARGIN
        );
        assert_eq!(
            validate_causal_trajectory_step(900_000, 850_000, 500_000, 0, 1_000_000, 0),
            CODE_ERR_CAUSAL_MARGIN
        );
        assert_eq!(
            validate_causal_trajectory_step(900_000, 850_000, 990_000, 1_000_000, 20_000, 0),
            CODE_ERR_CAUSAL_TRAJECTORY
        );
        assert_eq!(
            validate_causal_trajectory_step(900_000, 850_000, 500_000, 500_000, 40_000, 20_000),
            CODE_ERR_CAUSAL_TRAJECTORY
        );
    }

    #[test]
    fn acal_tau_and_lesion_boundaries_are_fail_closed() {
        assert_eq!(
            validate_acal_tau(ACAL_TAU_DERIVADO, ACAL_PROV_IN_MEMORY_SIMULATION, 0, 0),
            CODE_OK
        );
        assert_eq!(
            validate_acal_tau(ACAL_TAU_HIPOTESE, ACAL_PROV_IN_MEMORY_SIMULATION, 0, 0),
            CODE_OK
        );
        assert_eq!(
            validate_acal_tau(ACAL_TAU_CONFIRMADO, ACAL_PROV_IN_MEMORY_SIMULATION, 0, 0),
            CODE_ERR_ACAL_TAU_PROVENANCE_MISMATCH
        );
        assert_eq!(
            validate_acal_tau(ACAL_TAU_CONFIRMADO, ACAL_PROV_HARDWARE_ATTESTED, 1, 0),
            CODE_OK
        );
        assert_eq!(
            validate_acal_tau(ACAL_TAU_CONFIRMADO, ACAL_PROV_HARDWARE_ATTESTED, 0, 0),
            CODE_ERR_ACAL_TAU_PROVENANCE_MISMATCH
        );
        for bit in [
            ACAL_LESION_METACOGNITION,
            ACAL_LESION_BROADCAST,
            ACAL_LESION_ATTENTION_SCHEMA,
            ACAL_LESION_PROCESS_SELF_MODEL,
            ACAL_LESION_VALID_MASK,
        ] {
            assert_eq!(
                validate_acal_tau(ACAL_TAU_CONFIRMADO, ACAL_PROV_HARDWARE_ATTESTED, 1, bit),
                CODE_ERR_ACAL_LESION_ACTIVE
            );
        }
        assert_eq!(
            validate_acal_tau(ACAL_TAU_CONFIRMADO, ACAL_PROV_HARDWARE_ATTESTED, 1, 0x10),
            CODE_ERR_ACAL_UNKNOWN_LESION_BITS
        );
        assert_eq!(
            validate_acal_tau(5, ACAL_PROV_HARDWARE_ATTESTED, 1, 0),
            CODE_ERR_ACAL_INVALID_TAU
        );
        assert_eq!(
            validate_acal_tau(ACAL_TAU_CONFIRMADO, 2, 1, 0),
            CODE_ERR_ACAL_INVALID_PROVENANCE
        );
        assert_eq!(
            validate_acal_tau(ACAL_TAU_CONFIRMADO, ACAL_PROV_HARDWARE_ATTESTED, 2, 0),
            CODE_ERR_ACAL_INVALID_PROVENANCE
        );
    }
}
