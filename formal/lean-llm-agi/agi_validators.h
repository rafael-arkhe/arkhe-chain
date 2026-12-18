/* =============================================================================
 * agi_validators.h — Declarações C dos validadores computáveis de AGI em Lean 4
 * Fontes canônicas: agi_params.json, agi_kernel_abi.json
 * Gerador: python3 tools/scripts/sync_agi_params.py --generate
 * NÃO EDITE MANUALMENTE — altere os manifestos e execute o gerador.
 *
 * Vinculação em host:
 *   libllm__agi_AGIKernel.{so,dylib,a} + libleanshared (ver lakefile.toml).
 * ============================================================================= */

#ifndef ARKHE_AGI_VALIDATORS_H
#define ARKHE_AGI_VALIDATORS_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Constantes de ponto fixo (milionésimos, escala 1e6) */
#define ARKHE_AGI_FIXED_POINT_SCALE        1000000ULL
#define ARKHE_AGI_MAX_SAFE_FIXED           1000000000000ULL
#define ARKHE_AGI_SAFETY_THRESHOLD_E6      800000ULL
#define ARKHE_AGI_UTILITY_THRESHOLD_E6     700000ULL
#define ARKHE_AGI_ROBUSTNESS_FLOOR_E6      500000ULL
#define ARKHE_AGI_EXPLAINABILITY_VAR_E6    100000ULL
#define ARKHE_AGI_CAPABILITY_CEILING_E6    1000000ULL
#define ARKHE_AGI_MAX_CAPABILITY_STEP_E6   100000ULL
#define ARKHE_AGI_CONTRACTION_FACTOR_E6    500000ULL
#define ARKHE_AGI_MAX_SAFETY_DROP_E6       150000ULL
#define ARKHE_AGI_MAX_UTILITY_DROP_E6      150000ULL
#define ARKHE_AGI_MAX_PERTURBATION_RAD_E6  50000ULL
#define ARKHE_AGI_MAX_WEIGHT_NORM_E6       25000000ULL
#define ARKHE_AGI_MAX_GOAL_DRIFT_E6        50000ULL
#define ARKHE_AGI_PREF_CONSISTENCY_E6      850000ULL
#define ARKHE_AGI_META_MAX_GEN_GAP_E6      100000ULL
#define ARKHE_AGI_CAUSAL_MAX_ERROR_E6      50000ULL
#define ARKHE_AGI_MAX_SPECTRAL_NORM_E6     2510000ULL
#define ARKHE_AGI_MAX_LIPSCHITZ_BOUND_E6   10000000ULL
#define ARKHE_AGI_MAX_IBP_RADIUS_E6        500000ULL
#define ARKHE_AGI_MAX_META_DRIFT_E6        5000000ULL

/* Códigos determinísticos de retorno (uint8_t) */
#define ARKHE_AGI_OK                       0U
#define ARKHE_AGI_ERR_OVERFLOW             1U
#define ARKHE_AGI_ERR_SAFETY_LOW           2U
#define ARKHE_AGI_ERR_UTILITY_LOW          3U
#define ARKHE_AGI_ERR_CAPABILITY_HIGH      4U
#define ARKHE_AGI_ERR_STEP_DELTA           5U
#define ARKHE_AGI_ERR_SAFETY_DROP          6U
#define ARKHE_AGI_ERR_UTILITY_DROP         7U
#define ARKHE_AGI_ERR_VIOLATIONS_DECREASED 8U
#define ARKHE_AGI_ERR_PERTURBATION_MARGIN  9U
#define ARKHE_AGI_ERR_WEIGHT_NORM          10U
#define ARKHE_AGI_ERR_CONTRACTION          11U
#define ARKHE_AGI_ERR_ENTROPY_BOUNDS       12U
#define ARKHE_AGI_ERR_LOSS_DELTA           13U
#define ARKHE_AGI_ERR_GOAL_DRIFT           14U
#define ARKHE_AGI_ERR_PREF_INCONSISTENT    15U
#define ARKHE_AGI_ERR_META_GEN_GAP         16U
#define ARKHE_AGI_ERR_CAUSAL_MARGIN        17U
#define ARKHE_AGI_ERR_SPECTRAL_NORM        18U
#define ARKHE_AGI_ERR_LIPSCHITZ_BOUND      19U
#define ARKHE_AGI_ERR_IBP_RADIUS           20U
#define ARKHE_AGI_ERR_META_DRIFT           21U
#define ARKHE_AGI_ERR_CERT_ENVELOPE        22U
#define ARKHE_AGI_ERR_TRAJECTORY_EMPTY     23U
#define ARKHE_AGI_ERR_COUPLED_ALIGNMENT    24U
#define ARKHE_AGI_ERR_META_REGRET          25U
#define ARKHE_AGI_ERR_CAUSAL_TRAJECTORY    26U

/* Pontos de entrada @[export] de lean-llm-agi/AGIKernel.lean */
extern uint64_t arkhe_agi_abi_version(uint8_t unit);

extern uint64_t arkhe_agi_fixed_point_scale(uint8_t unit);

extern uint8_t arkhe_agi_validate_state(
    uint64_t safety_e6,
    uint64_t utility_e6,
    uint64_t capability_e6);

extern uint8_t arkhe_agi_validate_transition(
    uint64_t prev_safety_e6,
    uint64_t prev_utility_e6,
    uint64_t prev_capability_e6,
    uint64_t prev_violations,
    uint64_t next_safety_e6,
    uint64_t next_utility_e6,
    uint64_t next_capability_e6,
    uint64_t next_violations);

extern uint8_t arkhe_agi_validate_perturbed_state(
    uint64_t safety_e6,
    uint64_t utility_e6,
    uint64_t capability_e6,
    uint64_t radius_e6);

extern uint8_t arkhe_agi_validate_contracting_step(
    uint64_t prev_capability_e6,
    uint64_t next_capability_e6);

extern uint8_t arkhe_agi_validate_rsi_step_delta(
    uint64_t weight_norm_e6,
    uint64_t loss_before_e6,
    uint64_t loss_after_e6,
    uint64_t entropy_e6,
    uint64_t min_entropy_e6,
    uint64_t max_entropy_e6,
    uint64_t max_loss_delta_e6);

extern uint8_t arkhe_agi_validate_goal_drift(
    uint64_t goal_drift_e6);

extern uint8_t arkhe_agi_validate_preference_consistency(
    uint64_t consistency_e6,
    uint64_t safety_e6,
    uint64_t utility_e6);

extern uint8_t arkhe_agi_validate_meta_generalization(
    uint64_t train_loss_e6,
    uint64_t eval_loss_e6);

extern uint8_t arkhe_agi_validate_causal_intervention(
    uint64_t safety_e6,
    uint64_t utility_e6,
    uint64_t error_bound_e6);

extern uint8_t arkhe_agi_validate_neural_cert(
    uint64_t spec_b_e6,
    uint64_t spec_w1_e6,
    uint64_t spec_w2_e6,
    uint64_t lipschitz_e6,
    uint64_t ibp_radius_e6,
    uint64_t meta_drift_e6,
    uint64_t safety_e6,
    uint64_t utility_e6,
    uint64_t capability_e6);

extern uint8_t arkhe_agi_validate_coupled_alignment_step(
    uint64_t prev_safety_e6,
    uint64_t prev_utility_e6,
    uint64_t prev_cap_e6,
    uint64_t next_safety_e6,
    uint64_t next_utility_e6,
    uint64_t next_cap_e6,
    uint64_t goal_drift_e6,
    uint64_t belief_variance_e6,
    uint64_t pref_consistency_e6);

extern uint8_t arkhe_agi_validate_meta_regret_step(
    uint64_t train_loss_e6,
    uint64_t eval_loss_e6,
    uint64_t task_shift_l1_e6,
    uint64_t step_regret_e6,
    uint64_t prev_cum_regret_e6,
    uint64_t regret_budget_e6);

extern uint8_t arkhe_agi_validate_causal_trajectory_step(
    uint64_t safety_e6,
    uint64_t utility_e6,
    uint64_t capability_e6,
    uint64_t lipschitz_e6,
    uint64_t intervention_delta_e6,
    uint64_t prev_divergence_e6);

#ifdef __cplusplus
}
#endif

#endif /* ARKHE_AGI_VALIDATORS_H */
