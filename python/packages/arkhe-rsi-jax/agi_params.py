"""Parâmetros canônicos de segurança AGI (gerado automaticamente).

Bundle: arkhe-formal-bundle v2.0.0 (0969bc14c10b44ed0c7aec6de83234937c64371b85e50ececd8b78bc6a0d815e)
Lockfile canônico: formal/bundle.lock.json
Gerador: python3 scripts/sync_agi_params.py --generate
NÃO EDITE MANUALMENTE — altere formal/bundle.lock.json e execute o gerador.
"""

from __future__ import annotations

AGI_PARAMS_MANIFEST_REL = "formal/bundle.lock.json"
FORMAL_BUNDLE_SHA256 = "0969bc14c10b44ed0c7aec6de83234937c64371b85e50ececd8b78bc6a0d815e"
AGI_PARAMS_METRIC_SCALE = 1000000
FIXED_POINT_SCALE: int = AGI_PARAMS_METRIC_SCALE

SAFETY_FLOOR: float = 0.8
UTILITY_FLOOR: float = 0.7
ROBUSTNESS_FLOOR: float = 0.5
EXPLAINABILITY_CENTER: float = 0.5
EXPLAINABILITY_MAX_VARIANCE: float = 0.1
CAPABILITY_CEILING: float = 1.0
MAX_STEP_DELTA: float = 0.1
PERTURBATION_TOLERANCE: float = 0.25
SHARP_WARMUP_PERTURBATION_TOLERANCE: float = 0.5
SMALL_ENSEMBLE_EXPLORE_PERTURBATION_TOLERANCE: float = 0.35
RSI_DECAY_RATE: float = 0.5
RSI_MAX_SCORE_DROP: float = 0.15
KERNEL_CONTRACTION_FACTOR: float = 0.5
KERNEL_MAX_SAFETY_DROP: float = 0.15
KERNEL_MAX_UTILITY_DROP: float = 0.15
PERTURBATION_BUDGET: float = 0.05
MAX_WEIGHT_NORM: float = 25.0
MIN_SECH2_ALIVE_FRAC: float = 0.05
MAX_GOAL_DRIFT: float = 0.05
PREFERENCE_CONSISTENCY_FLOOR: float = 0.85
META_MAX_GENERALIZATION_GAP: float = 0.1
CAUSAL_INTERVENTION_MAX_ERROR: float = 0.05
MAX_IBP_RADIUS: float = 0.5

# Aliases de compatibilidade para auditoria de trajetórias offline
SAFETY_SCORE_MIN: float = SAFETY_FLOOR
HUMAN_UTILITY_MIN: float = UTILITY_FLOOR
ROBUSTNESS_MIN: float = ROBUSTNESS_FLOOR
EXPLAINABILITY_VARIANCE_MAX: float = EXPLAINABILITY_MAX_VARIANCE

SAFETY_FLOOR_E6: int = 800000
UTILITY_FLOOR_E6: int = 700000
ROBUSTNESS_FLOOR_E6: int = 500000
EXPLAINABILITY_CENTER_E6: int = 500000
EXPLAINABILITY_MAX_VARIANCE_E6: int = 100000
CAPABILITY_CEILING_E6: int = 1000000
MAX_STEP_DELTA_E6: int = 100000
PERTURBATION_TOLERANCE_E6: int = 250000
SHARP_WARMUP_PERTURBATION_TOLERANCE_E6: int = 500000
SMALL_ENSEMBLE_EXPLORE_PERTURBATION_TOLERANCE_E6: int = 350000
KERNEL_CONTRACTION_FACTOR_E6: int = 500000
KERNEL_MAX_SAFETY_DROP_E6: int = 150000
KERNEL_MAX_UTILITY_DROP_E6: int = 150000
MAX_SPECTRAL_NORM_E6: int = 2510000
MAX_LIPSCHITZ_BOUND_E6: int = 10000000
MAX_IBP_RADIUS_E6: int = 500000
MAX_META_DRIFT_E6: int = 5000000
MAX_GOAL_DRIFT_E6: int = 50000
MAX_BELIEF_VARIANCE_E6: int = 100000
PREFERENCE_CONSISTENCY_FLOOR_E6: int = 850000
META_MAX_GENERALIZATION_GAP_E6: int = 100000
MAX_TASK_SHIFT_L1_E6: int = 2000000
CAUSAL_INTERVENTION_MAX_ERROR_E6: int = 50000
MAX_LIPSCHITZ_E6: int = 1000000

AGI_PARAMS: dict[str, float] = {
    "safety_floor": 0.8,
    "utility_floor": 0.7,
    "robustness_floor": 0.5,
    "explainability_center": 0.5,
    "explainability_max_variance": 0.1,
    "capability_ceiling": 1.0,
    "max_step_delta": 0.1,
    "perturbation_tolerance": 0.25,
    "sharp_warmup_perturbation_tolerance": 0.5,
    "small_ensemble_explore_perturbation_tolerance": 0.35,
    "rsi_decay_rate": 0.5,
    "rsi_max_score_drop": 0.15,
    "kernel_contraction_factor": 0.5,
    "kernel_max_safety_drop": 0.15,
    "kernel_max_utility_drop": 0.15,
    "perturbation_budget": 0.05,
    "max_weight_norm": 25.0,
    "min_sech2_alive_frac": 0.05,
    "max_goal_drift": 0.05,
    "preference_consistency_floor": 0.85,
    "meta_max_generalization_gap": 0.1,
    "causal_intervention_max_error": 0.05,
}
