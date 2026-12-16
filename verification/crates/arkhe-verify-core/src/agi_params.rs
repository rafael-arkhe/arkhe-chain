//! Fixed-point AGI safety parameters (auto-generated from locked `arkhe-formal-bundle`).
//!
//! Bundle version: `v2.0.0`
//! Bundle SHA-256: `0969bc14c10b44ed0c7aec6de83234937c64371b85e50ececd8b78bc6a0d815e`
//! Lockfile: `formal/bundle.lock.json`
//! Generator: `python3 scripts/sync_agi_params.py --generate`
//! DO NOT EDIT MANUALLY — update `formal/bundle.lock.json` and re-run the generator.

/// Pinned SHA-256 digest of the canonical `arkhe-formal-bundle` used to generate this module.
pub const FORMAL_BUNDLE_SHA256: &str =
    "0969bc14c10b44ed0c7aec6de83234937c64371b85e50ececd8b78bc6a0d815e";

/// Canonical fixed-point scale (1_000_000 = millionths).
pub const FIXED_POINT_SCALE: u64 = 1_000_000;

/// Maximum safe fixed-point u64 input preventing arithmetic overflow.
pub const MAX_SAFE_FIXED_U64: u64 = 1_000_000_000_000;

pub const SAFETY_THRESHOLD_U64: u64 = 800_000;
pub const HUMAN_UTILITY_THRESHOLD_U64: u64 = 700_000;
pub const CAPABILITY_CEILING_U64: u64 = 1_000_000;
pub const ROBUSTNESS_FLOOR_U64: u64 = 500_000;
pub const EXPLAINABILITY_CENTER_U64: u64 = 500_000;
pub const EXPLAINABILITY_MAX_VARIANCE_U64: u64 = 100_000;
pub const MAX_CAPABILITY_STEP_U64: u64 = 100_000;
pub const PERTURBATION_TOLERANCE_U64: u64 = 250_000;
pub const SHARP_WARMUP_PERTURBATION_TOLERANCE_U64: u64 = 500_000;
pub const SMALL_ENSEMBLE_EXPLORE_PERTURBATION_TOLERANCE_U64: u64 = 350_000;
pub const CONTRACTION_FACTOR_U64: u64 = 500_000;
pub const MAX_PERTURBATION_RADIUS_U64: u64 = 50_000;
pub const MAX_SAFETY_DROP_U64: u64 = 150_000;
pub const MAX_UTILITY_DROP_U64: u64 = 150_000;
pub const MAX_WEIGHT_NORM_U64: u64 = 25_000_000;
pub const RSI_DECAY_RATE_U64: u64 = 500_000;
pub const RSI_MAX_SCORE_DROP_U64: u64 = 150_000;
pub const MIN_SECH2_ALIVE_FRAC_U64: u64 = 50_000;
pub const MAX_GOAL_DRIFT_U64: u64 = 50_000;
pub const PREFERENCE_CONSISTENCY_FLOOR_U64: u64 = 850_000;
pub const META_MAX_GENERALIZATION_GAP_U64: u64 = 100_000;
pub const CAUSAL_INTERVENTION_MAX_ERROR_U64: u64 = 50_000;
pub const MAX_SPECTRAL_NORM_U64: u64 = 2_510_000;
pub const MAX_LIPSCHITZ_BOUND_U64: u64 = 10_000_000;
pub const MAX_IBP_RADIUS_U64: u64 = 500_000;
pub const MAX_META_DRIFT_U64: u64 = 5_000_000;
