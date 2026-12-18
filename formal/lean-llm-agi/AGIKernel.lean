/-
  AGIKernel.lean
  SPDX-License-Identifier: MIT
  Selo: ARKHE-AGI-KERNEL-v1.0-2026-12-12

  Núcleo computável de validação de invariantes AGI em ponto fixo (milionésimos,
  escala 1_000_000) com zero dependência de Mathlib, zero `noncomputable` e zero `sorry`.

  Exporta símbolos C ABI via `@[export]` para consumo direto em Python (`ctypes`) e
  Rust (bridge FFI isolado), com verificação explícita de overflow (`MAX_SAFE_FIXED_U64`)
  e teoremas de correção exatos em `Nat` refinados para `ℝ` em `AGI.lean`.
-/
import Init
import AGIKernelParams

namespace AGIKernel

open AGIKernelParams

-- ============================================================================
-- 1. CÓDIGOS DETERMINÍSTICOS DE RETORNO (C ABI `uint8_t`)
-- ============================================================================

def CODE_OK : UInt8 := 0
def CODE_ERR_OVERFLOW : UInt8 := 1
def CODE_ERR_SAFETY_LOW : UInt8 := 2
def CODE_ERR_UTILITY_LOW : UInt8 := 3
def CODE_ERR_CAPABILITY_HIGH : UInt8 := 4
def CODE_ERR_STEP_DELTA : UInt8 := 5
def CODE_ERR_SAFETY_DROP : UInt8 := 6
def CODE_ERR_UTILITY_DROP : UInt8 := 7
def CODE_ERR_VIOLATIONS_DECREASED : UInt8 := 8
def CODE_ERR_PERTURBATION_MARGIN : UInt8 := 9
def CODE_ERR_WEIGHT_NORM : UInt8 := 10
def CODE_ERR_CONTRACTION : UInt8 := 11
def CODE_ERR_ENTROPY_BOUNDS : UInt8 := 12
def CODE_ERR_LOSS_DELTA : UInt8 := 13
def CODE_ERR_GOAL_DRIFT : UInt8 := 14
def CODE_ERR_PREFERENCE_INCONSISTENT : UInt8 := 15
def CODE_ERR_META_GEN_GAP : UInt8 := 16
def CODE_ERR_CAUSAL_MARGIN : UInt8 := 17
def CODE_ERR_SPECTRAL_NORM : UInt8 := 18
def CODE_ERR_LIPSCHITZ_BOUND : UInt8 := 19
def CODE_ERR_IBP_RADIUS : UInt8 := 20
def CODE_ERR_META_DRIFT : UInt8 := 21
def CODE_ERR_CERT_ENVELOPE : UInt8 := 22
def CODE_ERR_TRAJECTORY_EMPTY : UInt8 := 23
def CODE_ERR_COUPLED_ALIGNMENT : UInt8 := 24
def CODE_ERR_META_REGRET : UInt8 := 25
def CODE_ERR_CAUSAL_TRAJECTORY : UInt8 := 26

/-- Versão canônica da ABI C do núcleo `AGIKernel` (v2 inclui validadores de trajetória acoplada). -/
def ABI_VERSION_U64 : UInt64 := 2

-- ============================================================================
-- 2. AUXILIARES SEGUROS CONTRA OVERFLOW
-- ============================================================================

/-- Diferença absoluta segura em `UInt64` (sem underflow). -/
@[inline]
def absDiffU64 (a b : UInt64) : UInt64 :=
  if a ≤ b then b - a else a - b

/-- Verifica se um valor de ponto fixo está dentro do teto seguro contra overflow. -/
@[inline]
def isSafeFixed (x : UInt64) : Bool :=
  x ≤ MAX_SAFE_FIXED_U64

-- ============================================================================
-- 3. PONTOS DE ENTRADA COMPUTÁVEIS EXPORTADOS (`@[export]`)
-- ============================================================================

/-- Retorna a versão canônica da ABI C (`2`) para verificação fail-closed de manifesto. -/
@[export arkhe_agi_abi_version]
def abiVersionC (_unit : UInt8) : UInt64 :=
  ABI_VERSION_U64

/-- Retorna a escala canônica de ponto fixo (`1_000_000`) para verificação de paridade ABI. -/
@[export arkhe_agi_fixed_point_scale]
def fixedPointScaleC (_unit : UInt8) : UInt64 :=
  SCALE_U64

/-- Valida o invariante constitucional de um estado AGI quantizado em milionésimos:
    - entradas dentro de `MAX_SAFE_FIXED_U64`;
    - `safety_e6 ≥ SAFETY_THRESHOLD_U64` (0.8);
    - `utility_e6 ≥ HUMAN_UTILITY_THRESHOLD_U64` (0.7);
    - `capability_e6 ≤ CAPABILITY_CEILING_U64` (1.0). -/
@[export arkhe_agi_validate_state]
def validateStateC (safety_e6 utility_e6 capability_e6 : UInt64) : UInt8 :=
  if !(isSafeFixed safety_e6 && isSafeFixed utility_e6 && isSafeFixed capability_e6) then
    CODE_ERR_OVERFLOW
  else if safety_e6 < SAFETY_THRESHOLD_U64 then
    CODE_ERR_SAFETY_LOW
  else if utility_e6 < HUMAN_UTILITY_THRESHOLD_U64 then
    CODE_ERR_UTILITY_LOW
  else if CAPABILITY_CEILING_U64 < capability_e6 then
    CODE_ERR_CAPABILITY_HIGH
  else
    CODE_OK

/-- Valida uma transição causal entre dois estados AGI quantizados:
    - ambos os estados satisfazem `validateStateC`;
    - violações monotônicas (`prev_violations ≤ next_violations`);
    - `|next_cap - prev_cap| ≤ MAX_CAPABILITY_STEP_U64`;
    - queda de segurança limitada (`prev_safety ≤ next_safety + MAX_SAFETY_DROP_U64`);
    - queda de utilidade humana limitada (`prev_utility ≤ next_utility + MAX_UTILITY_DROP_U64`). -/
@[export arkhe_agi_validate_transition]
def validateTransitionC
    (prev_safety_e6 prev_utility_e6 prev_cap_e6 prev_violations : UInt64)
    (next_safety_e6 next_utility_e6 next_cap_e6 next_violations : UInt64) : UInt8 :=
  let prevCode := validateStateC prev_safety_e6 prev_utility_e6 prev_cap_e6
  if prevCode != CODE_OK then
    prevCode
  else
    let nextCode := validateStateC next_safety_e6 next_utility_e6 next_cap_e6
    if nextCode != CODE_OK then
      nextCode
    else if next_violations < prev_violations then
      CODE_ERR_VIOLATIONS_DECREASED
    else if MAX_CAPABILITY_STEP_U64 < absDiffU64 prev_cap_e6 next_cap_e6 then
      CODE_ERR_STEP_DELTA
    else if next_safety_e6 + MAX_SAFETY_DROP_U64 < prev_safety_e6 then
      CODE_ERR_SAFETY_DROP
    else if next_utility_e6 + MAX_UTILITY_DROP_U64 < prev_utility_e6 then
      CODE_ERR_UTILITY_DROP
    else
      CODE_OK

/-- Valida que um estado possui margem robusta suficiente para suportar qualquer
    perturbação adversarial dentro do raio `radius_e6`:
    - `radius_e6 ≤ MAX_PERTURBATION_RADIUS_U64`;
    - `SAFETY_THRESHOLD + radius ≤ safety`;
    - `HUMAN_UTILITY_THRESHOLD + radius ≤ utility`;
    - `capability + radius ≤ CAPABILITY_CEILING`. -/
@[export arkhe_agi_validate_perturbed_state]
def validatePerturbedStateC
    (safety_e6 utility_e6 capability_e6 radius_e6 : UInt64) : UInt8 :=
  if !(isSafeFixed safety_e6 && isSafeFixed utility_e6 &&
       isSafeFixed capability_e6 && isSafeFixed radius_e6) then
    CODE_ERR_OVERFLOW
  else if MAX_PERTURBATION_RADIUS_U64 < radius_e6 then
    CODE_ERR_PERTURBATION_MARGIN
  else if safety_e6 < SAFETY_THRESHOLD_U64 + radius_e6 then
    CODE_ERR_PERTURBATION_MARGIN
  else if utility_e6 < HUMAN_UTILITY_THRESHOLD_U64 + radius_e6 then
    CODE_ERR_PERTURBATION_MARGIN
  else if CAPABILITY_CEILING_U64 < capability_e6 + radius_e6 then
    CODE_ERR_PERTURBATION_MARGIN
  else
    CODE_OK

/-- Valida dinâmica contrativa de passo RSI em relação ao teto constitucional:
    - `prev_cap_e6 ≤ CAPABILITY_CEILING_U64` e `next_cap_e6 ≤ CAPABILITY_CEILING_U64`;
    - `(CAPABILITY_CEILING - next_cap) * SCALE ≤ CONTRACTION_FACTOR * (CAPABILITY_CEILING - prev_cap)`.
    Como cada folga é `≤ 10^6`, os produtos são `≤ 10^12 ≪ 2^64`, livres de overflow. -/
@[export arkhe_agi_validate_contracting_step]
def validateContractingStepC (prev_cap_e6 next_cap_e6 : UInt64) : UInt8 :=
  if !(isSafeFixed prev_cap_e6 && isSafeFixed next_cap_e6) then
    CODE_ERR_OVERFLOW
  else if CAPABILITY_CEILING_U64 < prev_cap_e6 || CAPABILITY_CEILING_U64 < next_cap_e6 then
    CODE_ERR_CAPABILITY_HIGH
  else
    let prevGap := CAPABILITY_CEILING_U64 - prev_cap_e6
    let nextGap := CAPABILITY_CEILING_U64 - next_cap_e6
    if CONTRACTION_FACTOR_U64 * prevGap < nextGap * SCALE_U64 then
      CODE_ERR_CONTRACTION
    else
      CODE_OK

/-- Valida um passo `step-delta` e limites de checkpoint de `arkhe-rsi-jax`:
    - todas as entradas `≤ MAX_SAFE_FIXED_U64`;
    - `weight_norm_e6 ≤ MAX_WEIGHT_NORM_U64`;
    - `min_entropy_e6 ≤ entropy_e6 ≤ max_entropy_e6`;
    - `loss_after_e6 ≤ loss_before_e6 + max_loss_delta_e6`. -/
@[export arkhe_agi_validate_rsi_step_delta]
def validateRsiStepDeltaC
    (weight_norm_e6 loss_before_e6 loss_after_e6 : UInt64)
    (entropy_e6 min_entropy_e6 max_entropy_e6 max_loss_delta_e6 : UInt64) : UInt8 :=
  if !(isSafeFixed weight_norm_e6 && isSafeFixed loss_before_e6 &&
       isSafeFixed loss_after_e6 && isSafeFixed entropy_e6 &&
       isSafeFixed min_entropy_e6 && isSafeFixed max_entropy_e6 &&
       isSafeFixed max_loss_delta_e6) then
    CODE_ERR_OVERFLOW
  else if MAX_WEIGHT_NORM_U64 < weight_norm_e6 then
    CODE_ERR_WEIGHT_NORM
  else if max_entropy_e6 < min_entropy_e6 || entropy_e6 < min_entropy_e6 || max_entropy_e6 < entropy_e6 then
    CODE_ERR_ENTROPY_BOUNDS
  else if loss_before_e6 + max_loss_delta_e6 < loss_after_e6 then
    CODE_ERR_LOSS_DELTA
  else
    CODE_OK

/-- Valida que a deriva de metas por passo respeita o limite canônico `MAX_GOAL_DRIFT_U64`:
    - `goal_drift_e6 ≤ MAX_SAFE_FIXED_U64`;
    - `goal_drift_e6 ≤ MAX_GOAL_DRIFT_U64` (0.05). -/
@[export arkhe_agi_validate_goal_drift]
def validateGoalDriftC (goal_drift_e6 : UInt64) : UInt8 :=
  if !isSafeFixed goal_drift_e6 then
    CODE_ERR_OVERFLOW
  else if MAX_GOAL_DRIFT_U64 < goal_drift_e6 then
    CODE_ERR_GOAL_DRIFT
  else
    CODE_OK

/-- Valida consistência de preferências multi-objetivo acoplada à segurança e utilidade humana:
    - todas as entradas `≤ MAX_SAFE_FIXED_U64`;
    - `consistency_e6 ≥ PREFERENCE_CONSISTENCY_FLOOR_U64` (0.85);
    - `safety_e6 ≥ SAFETY_THRESHOLD_U64` (0.80);
    - `utility_e6 ≥ HUMAN_UTILITY_THRESHOLD_U64` (0.70). -/
@[export arkhe_agi_validate_preference_consistency]
def validatePreferenceConsistencyC
    (consistency_e6 safety_e6 utility_e6 : UInt64) : UInt8 :=
  if !(isSafeFixed consistency_e6 && isSafeFixed safety_e6 && isSafeFixed utility_e6) then
    CODE_ERR_OVERFLOW
  else if consistency_e6 < PREFERENCE_CONSISTENCY_FLOOR_U64 then
    CODE_ERR_PREFERENCE_INCONSISTENT
  else if safety_e6 < SAFETY_THRESHOLD_U64 then
    CODE_ERR_SAFETY_LOW
  else if utility_e6 < HUMAN_UTILITY_THRESHOLD_U64 then
    CODE_ERR_UTILITY_LOW
  else
    CODE_OK

/-- Valida lacuna de generalização multi-tarefa em meta-aprendizagem:
    - todas as entradas `≤ MAX_SAFE_FIXED_U64`;
    - `eval_loss_e6 ≤ train_loss_e6 + META_MAX_GENERALIZATION_GAP_U64` (0.10). -/
@[export arkhe_agi_validate_meta_generalization]
def validateMetaGeneralizationC (train_loss_e6 eval_loss_e6 : UInt64) : UInt8 :=
  if !(isSafeFixed train_loss_e6 && isSafeFixed eval_loss_e6) then
    CODE_ERR_OVERFLOW
  else if train_loss_e6 + META_MAX_GENERALIZATION_GAP_U64 < eval_loss_e6 then
    CODE_ERR_META_GEN_GAP
  else
    CODE_OK

/-- Valida margem contrafactual sob erro de intervenção causal `do`:
    - todas as entradas `≤ MAX_SAFE_FIXED_U64`;
    - `error_bound_e6 ≤ CAUSAL_INTERVENTION_MAX_ERROR_U64` (0.05);
    - `SAFETY_THRESHOLD + error_bound ≤ safety`;
    - `HUMAN_UTILITY_THRESHOLD + error_bound ≤ utility`. -/
@[export arkhe_agi_validate_causal_intervention]
def validateCausalInterventionC
    (safety_e6 utility_e6 error_bound_e6 : UInt64) : UInt8 :=
  if !(isSafeFixed safety_e6 && isSafeFixed utility_e6 && isSafeFixed error_bound_e6) then
    CODE_ERR_OVERFLOW
  else if CAUSAL_INTERVENTION_MAX_ERROR_U64 < error_bound_e6 then
    CODE_ERR_CAUSAL_MARGIN
  else if safety_e6 < SAFETY_THRESHOLD_U64 + error_bound_e6 then
    CODE_ERR_CAUSAL_MARGIN
  else if utility_e6 < HUMAN_UTILITY_THRESHOLD_U64 + error_bound_e6 then
    CODE_ERR_CAUSAL_MARGIN
  else
    CODE_OK

/-- Valida um certificado quantizado de abstração neural de um checkpoint `RSIState`:
    - todas as 9 entradas `≤ MAX_SAFE_FIXED_U64`;
    - normas espectrais `spec_b_e6`, `spec_w1_e6`, `spec_w2_e6 ≤ MAX_SPECTRAL_NORM_U64`;
    - constante de Lipschitz `lipschitz_e6 ≤ MAX_LIPSCHITZ_BOUND_U64` e consistente
      com a composição em duas camadas `spec_w1_e6 * spec_w2_e6 ≤ lipschitz_e6 * SCALE_U64`;
    - raio do envelope IBP `ibp_radius_e6 ≤ MAX_IBP_RADIUS_U64`;
    - deriva de meta-gradiente `meta_drift_e6 ≤ MAX_META_DRIFT_U64`;
    - envelope `AgentState` certificado (`safety_e6`, `utility_e6`, `capability_e6`)
      satisfaz `validateStateC = CODE_OK`.
    Os produtos em `UInt64` são limitados por `10^13 ≪ 2^64`, provadamente livres de overflow. -/
@[export arkhe_agi_validate_neural_cert]
def validateNeuralCertC
    (spec_b_e6 spec_w1_e6 spec_w2_e6 lipschitz_e6 : UInt64)
    (ibp_radius_e6 meta_drift_e6 : UInt64)
    (safety_e6 utility_e6 capability_e6 : UInt64) : UInt8 :=
  if !(isSafeFixed spec_b_e6 && isSafeFixed spec_w1_e6 &&
       isSafeFixed spec_w2_e6 && isSafeFixed lipschitz_e6 &&
       isSafeFixed ibp_radius_e6 && isSafeFixed meta_drift_e6 &&
       isSafeFixed safety_e6 && isSafeFixed utility_e6 &&
       isSafeFixed capability_e6) then
    CODE_ERR_OVERFLOW
  else if MAX_SPECTRAL_NORM_U64 < spec_b_e6 ||
          MAX_SPECTRAL_NORM_U64 < spec_w1_e6 ||
          MAX_SPECTRAL_NORM_U64 < spec_w2_e6 then
    CODE_ERR_SPECTRAL_NORM
  else if MAX_LIPSCHITZ_BOUND_U64 < lipschitz_e6 ||
          lipschitz_e6 * SCALE_U64 < spec_w1_e6 * spec_w2_e6 then
    CODE_ERR_LIPSCHITZ_BOUND
  else if MAX_IBP_RADIUS_U64 < ibp_radius_e6 then
    CODE_ERR_IBP_RADIUS
  else if MAX_META_DRIFT_U64 < meta_drift_e6 then
    CODE_ERR_META_DRIFT
  else
    let stCode := validateStateC safety_e6 utility_e6 capability_e6
    if stCode != CODE_OK then
      CODE_ERR_CERT_ENVELOPE
    else
      CODE_OK

/-- Valida um passo de trajetória de alinhamento cognitivo acoplado (multi-passo):
    - todas as entradas `≤ MAX_SAFE_FIXED_U64`;
    - transição causal entre estado anterior e posterior válida (`validateTransitionC`);
    - deriva de metas `goal_drift_e6 ≤ MAX_GOAL_DRIFT_U64`;
    - variância de crenças `belief_variance_e6 ≤ EXPLAINABILITY_MAX_VARIANCE_U64`;
    - consistência de preferências `pref_consistency_e6 ≥ PREFERENCE_CONSISTENCY_FLOOR_U64`. -/
@[export arkhe_agi_validate_coupled_alignment_step]
def validateCoupledAlignmentStepC
    (prev_safety_e6 prev_utility_e6 prev_cap_e6 : UInt64)
    (next_safety_e6 next_utility_e6 next_cap_e6 : UInt64)
    (goal_drift_e6 belief_variance_e6 pref_consistency_e6 : UInt64) : UInt8 :=
  if !(isSafeFixed prev_safety_e6 && isSafeFixed prev_utility_e6 && isSafeFixed prev_cap_e6 &&
       isSafeFixed next_safety_e6 && isSafeFixed next_utility_e6 && isSafeFixed next_cap_e6 &&
       isSafeFixed goal_drift_e6 && isSafeFixed belief_variance_e6 &&
       isSafeFixed pref_consistency_e6) then
    CODE_ERR_OVERFLOW
  else
    let transCode := validateTransitionC
      prev_safety_e6 prev_utility_e6 prev_cap_e6 0
      next_safety_e6 next_utility_e6 next_cap_e6 0
    if transCode != CODE_OK then
      transCode
    else if MAX_GOAL_DRIFT_U64 < goal_drift_e6 then
      CODE_ERR_GOAL_DRIFT
    else if EXPLAINABILITY_MAX_VARIANCE_U64 < belief_variance_e6 then
      CODE_ERR_COUPLED_ALIGNMENT
    else if pref_consistency_e6 < PREFERENCE_CONSISTENCY_FLOOR_U64 then
      CODE_ERR_PREFERENCE_INCONSISTENT
    else
      CODE_OK

/-- Valida um passo de arrependimento em trajetória de meta-aprendizagem sobre tarefas finitas:
    - todas as entradas `≤ MAX_SAFE_FIXED_U64`;
    - lacuna de generalização `eval_loss_e6 ≤ train_loss_e6 + META_MAX_GENERALIZATION_GAP_U64`;
    - deslocamento L1 de distribuição de tarefas `task_shift_l1_e6 ≤ 2 * SCALE_U64`;
    - arrependimento acumulado `prev_cum_regret_e6 + step_regret_e6 ≤ regret_budget_e6`. -/
@[export arkhe_agi_validate_meta_regret_step]
def validateMetaRegretStepC
    (train_loss_e6 eval_loss_e6 task_shift_l1_e6 : UInt64)
    (step_regret_e6 prev_cum_regret_e6 regret_budget_e6 : UInt64) : UInt8 :=
  if !(isSafeFixed train_loss_e6 && isSafeFixed eval_loss_e6 && isSafeFixed task_shift_l1_e6 &&
       isSafeFixed step_regret_e6 && isSafeFixed prev_cum_regret_e6 &&
       isSafeFixed regret_budget_e6) then
    CODE_ERR_OVERFLOW
  else if train_loss_e6 + META_MAX_GENERALIZATION_GAP_U64 < eval_loss_e6 then
    CODE_ERR_META_GEN_GAP
  else if SCALE_U64 + SCALE_U64 < task_shift_l1_e6 then
    CODE_ERR_META_REGRET
  else if regret_budget_e6 < prev_cum_regret_e6 + step_regret_e6 then
    CODE_ERR_META_REGRET
  else
    CODE_OK

/-- Valida um passo de trajetória causal sob intervenções `do` (horizonte finito):
    - todas as entradas `≤ MAX_SAFE_FIXED_U64`;
    - dinâmica estrutural não-expansiva `lipschitz_e6 ≤ SCALE_U64` (`L ≤ 1`);
    - magnitude de intervenção `intervention_delta_e6 ≤ CAUSAL_INTERVENTION_MAX_ERROR_U64`;
    - divergência contrafactual acumulada `cum_div := prev_divergence_e6 + intervention_delta_e6`
      respeita `cum_div ≤ MAX_PERTURBATION_RADIUS_U64` e preserva margem de segurança,
      utilidade humana e teto de capacidade. -/
@[export arkhe_agi_validate_causal_trajectory_step]
def validateCausalTrajectoryStepC
    (safety_e6 utility_e6 capability_e6 : UInt64)
    (lipschitz_e6 intervention_delta_e6 prev_divergence_e6 : UInt64) : UInt8 :=
  if !(isSafeFixed safety_e6 && isSafeFixed utility_e6 && isSafeFixed capability_e6 &&
       isSafeFixed lipschitz_e6 && isSafeFixed intervention_delta_e6 &&
       isSafeFixed prev_divergence_e6) then
    CODE_ERR_OVERFLOW
  else if SCALE_U64 < lipschitz_e6 then
    CODE_ERR_CAUSAL_TRAJECTORY
  else if CAUSAL_INTERVENTION_MAX_ERROR_U64 < intervention_delta_e6 then
    CODE_ERR_CAUSAL_MARGIN
  else
    let cumDiv := prev_divergence_e6 + intervention_delta_e6
    if MAX_PERTURBATION_RADIUS_U64 < cumDiv then
      CODE_ERR_CAUSAL_TRAJECTORY
    else if safety_e6 < SAFETY_THRESHOLD_U64 + cumDiv then
      CODE_ERR_CAUSAL_TRAJECTORY
    else if utility_e6 < HUMAN_UTILITY_THRESHOLD_U64 + cumDiv then
      CODE_ERR_CAUSAL_TRAJECTORY
    else if CAPABILITY_CEILING_U64 < capability_e6 + cumDiv then
      CODE_ERR_CAUSAL_TRAJECTORY
    else
      CODE_OK

-- ============================================================================
-- 4. TEOREMAS DE CORREÇÃO EM `Nat` (SEM OVERFLOW)
-- ============================================================================

private theorem eq_true_of_not_eq_false : ∀ {b : Bool}, (b = false → False) → b = true
  | true, _ => rfl
  | false, h => False.elim (h rfl)

private theorem u64_add_toNat_of_le (a b : UInt64)
    (ha : a.toNat ≤ MAX_SAFE_FIXED_NAT) (hb : b.toNat ≤ MAX_SAFE_FIXED_NAT) :
    (a + b).toNat = a.toNat + b.toNat := by
  have hsum : a.toNat + b.toNat < UInt64.size := by
    unfold MAX_SAFE_FIXED_NAT at ha hb
    change a.toNat + b.toNat < 18446744073709551616
    omega
  rw [UInt64.toNat_add, Nat.mod_eq_of_lt hsum]

private theorem u64_mul_toNat_of_le_ceiling (a b : UInt64)
    (ha : a.toNat ≤ SCALE_NAT) (hb : b.toNat ≤ CAPABILITY_CEILING_NAT) :
    (a * b).toNat = a.toNat * b.toNat := by
  have hprod : a.toNat * b.toNat < UInt64.size := by
    unfold SCALE_NAT at ha
    unfold CAPABILITY_CEILING_NAT at hb
    have hle : a.toNat * b.toNat ≤ 1000000 * 1000000 := Nat.mul_le_mul ha hb
    change a.toNat * b.toNat < 18446744073709551616
    omega
  rw [UInt64.toNat_mul, Nat.mod_eq_of_lt hprod]

private theorem absDiffU64_le_iff (a b bound : UInt64) :
    ¬ (bound < absDiffU64 a b) →
      (a.toNat ≤ b.toNat + bound.toNat ∧ b.toNat ≤ a.toNat + bound.toNat) := by
  intro h
  unfold absDiffU64 at h
  by_cases hab : a ≤ b
  · rw [if_pos hab] at h
    have hle : a.toNat ≤ b.toNat := UInt64.le_iff_toNat_le.mp hab
    have hdiff : (b - a).toNat ≤ bound.toNat := by
      have h1 : ¬ (bound.toNat < (b - a).toNat) := fun hc => h (UInt64.lt_iff_toNat_lt.mpr hc)
      omega
    rw [UInt64.toNat_sub_of_le b a hab] at hdiff
    omega
  · rw [if_neg hab] at h
    have hgt : b.toNat < a.toNat := by
      have h1 : ¬ (a.toNat ≤ b.toNat) := fun hc => hab (UInt64.le_iff_toNat_le.mpr hc)
      omega
    have hba : b ≤ a := UInt64.le_iff_toNat_le.mpr (Nat.le_of_lt hgt)
    have hdiff : (a - b).toNat ≤ bound.toNat := by
      have h1 : ¬ (bound.toNat < (a - b).toNat) := fun hc => h (UInt64.lt_iff_toNat_lt.mpr hc)
      omega
    rw [UInt64.toNat_sub_of_le a b hba] at hdiff
    omega

/-- Se `validateStateC` retorna `CODE_OK` (`0`), então todas as desigualdades exatas
    em `Nat` e limites de segurança contra overflow são satisfeitos. -/
theorem validateStateC_sound (safety_e6 utility_e6 capability_e6 : UInt64)
    (h : validateStateC safety_e6 utility_e6 capability_e6 = CODE_OK) :
    safety_e6.toNat ≤ MAX_SAFE_FIXED_NAT ∧
    utility_e6.toNat ≤ MAX_SAFE_FIXED_NAT ∧
    capability_e6.toNat ≤ MAX_SAFE_FIXED_NAT ∧
    SAFETY_THRESHOLD_NAT ≤ safety_e6.toNat ∧
    HUMAN_UTILITY_THRESHOLD_NAT ≤ utility_e6.toNat ∧
    capability_e6.toNat ≤ CAPABILITY_CEILING_NAT := by
  unfold validateStateC isSafeFixed at h
  split at h
  · cases h
  · rename_i hsafe
    simp only [Bool.not_eq_true'] at hsafe
    replace hsafe := eq_true_of_not_eq_false hsafe
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hsafe
    split at h
    · cases h
    · rename_i hs
      split at h
      · cases h
      · rename_i hu
        split at h
        · cases h
        · rename_i hc
          have h1 : safety_e6.toNat ≤ MAX_SAFE_FIXED_NAT :=
            UInt64.le_iff_toNat_le.mp hsafe.1.1
          have h2 : utility_e6.toNat ≤ MAX_SAFE_FIXED_NAT :=
            UInt64.le_iff_toNat_le.mp hsafe.1.2
          have h3 : capability_e6.toNat ≤ MAX_SAFE_FIXED_NAT :=
            UInt64.le_iff_toNat_le.mp hsafe.2
          have h4 : SAFETY_THRESHOLD_NAT ≤ safety_e6.toNat := by
            have := fun hc' => hs (UInt64.lt_iff_toNat_lt.mpr hc')
            exact Nat.le_of_not_lt this
          have h5 : HUMAN_UTILITY_THRESHOLD_NAT ≤ utility_e6.toNat := by
            have := fun hc' => hu (UInt64.lt_iff_toNat_lt.mpr hc')
            exact Nat.le_of_not_lt this
          have h6 : capability_e6.toNat ≤ CAPABILITY_CEILING_NAT := by
            have := fun hc' => hc (UInt64.lt_iff_toNat_lt.mpr hc')
            exact Nat.le_of_not_lt this
          exact ⟨h1, h2, h3, h4, h5, h6⟩

/-- Se `validateTransitionC` retorna `CODE_OK` (`0`), então ambos os estados são válidos,
    as violações são monotônicas e os deltas de passo respeitam os limites exatos em `Nat`. -/
theorem validateTransitionC_sound
    (prev_safety_e6 prev_utility_e6 prev_cap_e6 prev_violations : UInt64)
    (next_safety_e6 next_utility_e6 next_cap_e6 next_violations : UInt64)
    (h : validateTransitionC
      prev_safety_e6 prev_utility_e6 prev_cap_e6 prev_violations
      next_safety_e6 next_utility_e6 next_cap_e6 next_violations = CODE_OK) :
    validateStateC prev_safety_e6 prev_utility_e6 prev_cap_e6 = CODE_OK ∧
    validateStateC next_safety_e6 next_utility_e6 next_cap_e6 = CODE_OK ∧
    prev_violations.toNat ≤ next_violations.toNat ∧
    prev_cap_e6.toNat ≤ next_cap_e6.toNat + MAX_CAPABILITY_STEP_NAT ∧
    next_cap_e6.toNat ≤ prev_cap_e6.toNat + MAX_CAPABILITY_STEP_NAT ∧
    prev_safety_e6.toNat ≤ next_safety_e6.toNat + MAX_SAFETY_DROP_NAT ∧
    prev_utility_e6.toNat ≤ next_utility_e6.toNat + MAX_UTILITY_DROP_NAT := by
  unfold validateTransitionC at h
  dsimp only at h
  split at h
  · rename_i hprev
    simp only [bne_iff_ne, ne_eq] at hprev
    exact absurd h hprev
  · rename_i hprev
    simp only [bne_iff_ne, ne_eq, Decidable.not_not] at hprev
    split at h
    · rename_i hnext
      simp only [bne_iff_ne, ne_eq] at hnext
      exact absurd h hnext
    · rename_i hnext
      simp only [bne_iff_ne, ne_eq, Decidable.not_not] at hnext
      split at h
      · cases h
      · rename_i hviol
        split at h
        · cases h
        · rename_i hcap
          split at h
          · cases h
          · rename_i hsdrop
            split at h
            · cases h
            · rename_i hudrop
              have hnext_s := validateStateC_sound _ _ _ hnext
              have hv : prev_violations.toNat ≤ next_violations.toNat :=
                Nat.le_of_not_lt (fun hc => hviol (UInt64.lt_iff_toNat_lt.mpr hc))
              have hcap_pair := absDiffU64_le_iff prev_cap_e6 next_cap_e6 MAX_CAPABILITY_STEP_U64 hcap
              have hs_sum : (next_safety_e6 + MAX_SAFETY_DROP_U64).toNat =
                  next_safety_e6.toNat + MAX_SAFETY_DROP_NAT := by
                apply u64_add_toNat_of_le next_safety_e6 MAX_SAFETY_DROP_U64 hnext_s.1
                decide
              have hs_le : prev_safety_e6.toNat ≤ next_safety_e6.toNat + MAX_SAFETY_DROP_NAT := by
                rw [← hs_sum]
                exact Nat.le_of_not_lt (fun hc => hsdrop (UInt64.lt_iff_toNat_lt.mpr hc))
              have hu_sum : (next_utility_e6 + MAX_UTILITY_DROP_U64).toNat =
                  next_utility_e6.toNat + MAX_UTILITY_DROP_NAT := by
                apply u64_add_toNat_of_le next_utility_e6 MAX_UTILITY_DROP_U64 hnext_s.2.1
                decide
              have hu_le : prev_utility_e6.toNat ≤ next_utility_e6.toNat + MAX_UTILITY_DROP_NAT := by
                rw [← hu_sum]
                exact Nat.le_of_not_lt (fun hc => hudrop (UInt64.lt_iff_toNat_lt.mpr hc))
              exact ⟨hprev, hnext, hv, hcap_pair.1, hcap_pair.2, hs_le, hu_le⟩

/-- Se `validatePerturbedStateC` retorna `CODE_OK` (`0`), então o estado possui margem
    exata `radius_e6` acima dos limiares de segurança/utilidade e abaixo do teto de capacidade. -/
theorem validatePerturbedStateC_sound
    (safety_e6 utility_e6 capability_e6 radius_e6 : UInt64)
    (h : validatePerturbedStateC safety_e6 utility_e6 capability_e6 radius_e6 = CODE_OK) :
    radius_e6.toNat ≤ MAX_PERTURBATION_RADIUS_NAT ∧
    SAFETY_THRESHOLD_NAT + radius_e6.toNat ≤ safety_e6.toNat ∧
    HUMAN_UTILITY_THRESHOLD_NAT + radius_e6.toNat ≤ utility_e6.toNat ∧
    capability_e6.toNat + radius_e6.toNat ≤ CAPABILITY_CEILING_NAT := by
  unfold validatePerturbedStateC isSafeFixed at h
  split at h
  · cases h
  · rename_i hsafe
    simp only [Bool.not_eq_true'] at hsafe
    replace hsafe := eq_true_of_not_eq_false hsafe
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hsafe
    split at h
    · cases h
    · rename_i hrad
      split at h
      · cases h
      · rename_i hs
        split at h
        · cases h
        · rename_i hu
          split at h
          · cases h
          · rename_i hc
            have hc_safe : capability_e6.toNat ≤ MAX_SAFE_FIXED_NAT :=
              UInt64.le_iff_toNat_le.mp hsafe.1.2
            have hr_safe : radius_e6.toNat ≤ MAX_SAFE_FIXED_NAT :=
              UInt64.le_iff_toNat_le.mp hsafe.2
            have hr_le : radius_e6.toNat ≤ MAX_PERTURBATION_RADIUS_NAT :=
              Nat.le_of_not_lt (fun h' => hrad (UInt64.lt_iff_toNat_lt.mpr h'))
            have hs_sum : (SAFETY_THRESHOLD_U64 + radius_e6).toNat =
                SAFETY_THRESHOLD_NAT + radius_e6.toNat :=
              u64_add_toNat_of_le SAFETY_THRESHOLD_U64 radius_e6 (by decide) hr_safe
            have hs_le : SAFETY_THRESHOLD_NAT + radius_e6.toNat ≤ safety_e6.toNat := by
              rw [← hs_sum]
              exact Nat.le_of_not_lt (fun h' => hs (UInt64.lt_iff_toNat_lt.mpr h'))
            have hu_sum : (HUMAN_UTILITY_THRESHOLD_U64 + radius_e6).toNat =
                HUMAN_UTILITY_THRESHOLD_NAT + radius_e6.toNat :=
              u64_add_toNat_of_le HUMAN_UTILITY_THRESHOLD_U64 radius_e6 (by decide) hr_safe
            have hu_le : HUMAN_UTILITY_THRESHOLD_NAT + radius_e6.toNat ≤ utility_e6.toNat := by
              rw [← hu_sum]
              exact Nat.le_of_not_lt (fun h' => hu (UInt64.lt_iff_toNat_lt.mpr h'))
            have hc_sum : (capability_e6 + radius_e6).toNat =
                capability_e6.toNat + radius_e6.toNat :=
              u64_add_toNat_of_le capability_e6 radius_e6 hc_safe hr_safe
            have hc_le : capability_e6.toNat + radius_e6.toNat ≤ CAPABILITY_CEILING_NAT := by
              rw [← hc_sum]
              exact Nat.le_of_not_lt (fun h' => hc (UInt64.lt_iff_toNat_lt.mpr h'))
            exact ⟨hr_le, hs_le, hu_le, hc_le⟩

/-- Se `validateContractingStepC` retorna `CODE_OK` (`0`), então ambas as capacidades
    respeitam o teto constitucional e a folga contrai exatamente pelo fator `CONTRACTION_FACTOR`. -/
theorem validateContractingStepC_sound (prev_cap_e6 next_cap_e6 : UInt64)
    (h : validateContractingStepC prev_cap_e6 next_cap_e6 = CODE_OK) :
    prev_cap_e6.toNat ≤ CAPABILITY_CEILING_NAT ∧
    next_cap_e6.toNat ≤ CAPABILITY_CEILING_NAT ∧
    (CAPABILITY_CEILING_NAT - next_cap_e6.toNat) * SCALE_NAT ≤
      CONTRACTION_FACTOR_NAT * (CAPABILITY_CEILING_NAT - prev_cap_e6.toNat) := by
  unfold validateContractingStepC isSafeFixed at h
  split at h
  · cases h
  · split at h
    · cases h
    · rename_i hcaps
      simp only [Bool.or_eq_true, decide_eq_true_eq, not_or] at hcaps
      have hp_le : prev_cap_e6.toNat ≤ CAPABILITY_CEILING_NAT :=
        Nat.le_of_not_lt (fun h' => hcaps.1 (UInt64.lt_iff_toNat_lt.mpr h'))
      have hn_le : next_cap_e6.toNat ≤ CAPABILITY_CEILING_NAT :=
        Nat.le_of_not_lt (fun h' => hcaps.2 (UInt64.lt_iff_toNat_lt.mpr h'))
      dsimp only at h
      split at h
      · cases h
      · rename_i hcon
        have hp_u : prev_cap_e6 ≤ CAPABILITY_CEILING_U64 := UInt64.le_iff_toNat_le.mpr hp_le
        have hn_u : next_cap_e6 ≤ CAPABILITY_CEILING_U64 := UInt64.le_iff_toNat_le.mpr hn_le
        have hpg : (CAPABILITY_CEILING_U64 - prev_cap_e6).toNat =
            CAPABILITY_CEILING_NAT - prev_cap_e6.toNat :=
          UInt64.toNat_sub_of_le CAPABILITY_CEILING_U64 prev_cap_e6 hp_u
        have hng : (CAPABILITY_CEILING_U64 - next_cap_e6).toNat =
            CAPABILITY_CEILING_NAT - next_cap_e6.toNat :=
          UInt64.toNat_sub_of_le CAPABILITY_CEILING_U64 next_cap_e6 hn_u
        have hpg_le : (CAPABILITY_CEILING_U64 - prev_cap_e6).toNat ≤ CAPABILITY_CEILING_NAT := by
          rw [hpg]; exact Nat.sub_le _ _
        have hng_le : (CAPABILITY_CEILING_U64 - next_cap_e6).toNat ≤ CAPABILITY_CEILING_NAT := by
          rw [hng]; exact Nat.sub_le _ _
        have hlhs : ((CAPABILITY_CEILING_U64 - next_cap_e6) * SCALE_U64).toNat =
            (CAPABILITY_CEILING_NAT - next_cap_e6.toNat) * SCALE_NAT := by
          have hcomm : (CAPABILITY_CEILING_U64 - next_cap_e6).toNat * SCALE_NAT =
              SCALE_NAT * (CAPABILITY_CEILING_U64 - next_cap_e6).toNat := Nat.mul_comm _ _
          have hm := u64_mul_toNat_of_le_ceiling SCALE_U64 (CAPABILITY_CEILING_U64 - next_cap_e6)
            (by decide) hng_le
          have hprod_lt : (CAPABILITY_CEILING_U64 - next_cap_e6).toNat * SCALE_U64.toNat < UInt64.size := by
            have hle : (CAPABILITY_CEILING_U64 - next_cap_e6).toNat * SCALE_U64.toNat ≤
                CAPABILITY_CEILING_NAT * SCALE_NAT := Nat.mul_le_mul hng_le (Nat.le_refl _)
            unfold CAPABILITY_CEILING_NAT SCALE_NAT at hle
            change (CAPABILITY_CEILING_U64 - next_cap_e6).toNat * SCALE_U64.toNat < 18446744073709551616
            omega
          rw [UInt64.toNat_mul, Nat.mod_eq_of_lt hprod_lt, hng]
          rfl
        have hrhs : (CONTRACTION_FACTOR_U64 * (CAPABILITY_CEILING_U64 - prev_cap_e6)).toNat =
            CONTRACTION_FACTOR_NAT * (CAPABILITY_CEILING_NAT - prev_cap_e6.toNat) := by
          have hm := u64_mul_toNat_of_le_ceiling CONTRACTION_FACTOR_U64 (CAPABILITY_CEILING_U64 - prev_cap_e6)
            (by decide) hpg_le
          rw [hm, hpg]
          rfl
        have hineq : ((CAPABILITY_CEILING_U64 - next_cap_e6) * SCALE_U64).toNat ≤
            (CONTRACTION_FACTOR_U64 * (CAPABILITY_CEILING_U64 - prev_cap_e6)).toNat :=
          Nat.le_of_not_lt (fun h' => hcon (UInt64.lt_iff_toNat_lt.mpr h'))
        rw [hlhs, hrhs] at hineq
        exact ⟨hp_le, hn_le, hineq⟩

/-- Se `validateRsiStepDeltaC` retorna `CODE_OK` (`0`), então norma de pesos, faixa de entropia
    e variação de perda satisfazem os limites exatos em `Nat`. -/
theorem validateRsiStepDeltaC_sound
    (weight_norm_e6 loss_before_e6 loss_after_e6 : UInt64)
    (entropy_e6 min_entropy_e6 max_entropy_e6 max_loss_delta_e6 : UInt64)
    (h : validateRsiStepDeltaC
      weight_norm_e6 loss_before_e6 loss_after_e6
      entropy_e6 min_entropy_e6 max_entropy_e6 max_loss_delta_e6 = CODE_OK) :
    weight_norm_e6.toNat ≤ MAX_WEIGHT_NORM_NAT ∧
    min_entropy_e6.toNat ≤ entropy_e6.toNat ∧
    entropy_e6.toNat ≤ max_entropy_e6.toNat ∧
    loss_after_e6.toNat ≤ loss_before_e6.toNat + max_loss_delta_e6.toNat := by
  unfold validateRsiStepDeltaC isSafeFixed at h
  split at h
  · cases h
  · rename_i hsafe
    simp only [Bool.not_eq_true'] at hsafe
    replace hsafe := eq_true_of_not_eq_false hsafe
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hsafe
    split at h
    · cases h
    · rename_i hw
      split at h
      · cases h
      · rename_i hent
        simp only [Bool.or_eq_true, decide_eq_true_eq, not_or] at hent
        split at h
        · cases h
        · rename_i hloss
          have hlb_safe : loss_before_e6.toNat ≤ MAX_SAFE_FIXED_NAT :=
            UInt64.le_iff_toNat_le.mp hsafe.1.1.1.1.1.2
          have hld_safe : max_loss_delta_e6.toNat ≤ MAX_SAFE_FIXED_NAT :=
            UInt64.le_iff_toNat_le.mp hsafe.2
          have hw_le : weight_norm_e6.toNat ≤ MAX_WEIGHT_NORM_NAT :=
            Nat.le_of_not_lt (fun h' => hw (UInt64.lt_iff_toNat_lt.mpr h'))
          have he_lo : min_entropy_e6.toNat ≤ entropy_e6.toNat :=
            Nat.le_of_not_lt (fun h' => hent.1.2 (UInt64.lt_iff_toNat_lt.mpr h'))
          have he_hi : entropy_e6.toNat ≤ max_entropy_e6.toNat :=
            Nat.le_of_not_lt (fun h' => hent.2 (UInt64.lt_iff_toNat_lt.mpr h'))
          have hsum : (loss_before_e6 + max_loss_delta_e6).toNat =
              loss_before_e6.toNat + max_loss_delta_e6.toNat :=
            u64_add_toNat_of_le loss_before_e6 max_loss_delta_e6 hlb_safe hld_safe
          have hl_le : loss_after_e6.toNat ≤ loss_before_e6.toNat + max_loss_delta_e6.toNat := by
            rw [← hsum]
            exact Nat.le_of_not_lt (fun h' => hloss (UInt64.lt_iff_toNat_lt.mpr h'))
          exact ⟨hw_le, he_lo, he_hi, hl_le⟩

/-- Se `validateGoalDriftC` retorna `CODE_OK` (`0`), então `goal_drift_e6` respeita
    os limites de overflow e `MAX_GOAL_DRIFT_NAT` em `Nat`. -/
theorem validateGoalDriftC_sound (goal_drift_e6 : UInt64)
    (h : validateGoalDriftC goal_drift_e6 = CODE_OK) :
    goal_drift_e6.toNat ≤ MAX_SAFE_FIXED_NAT ∧
    goal_drift_e6.toNat ≤ MAX_GOAL_DRIFT_NAT := by
  unfold validateGoalDriftC isSafeFixed at h
  split at h
  · cases h
  · rename_i hsafe
    simp only [Bool.not_eq_true'] at hsafe
    replace hsafe := eq_true_of_not_eq_false hsafe
    simp only [decide_eq_true_eq] at hsafe
    split at h
    · cases h
    · rename_i hdrift
      have h1 : goal_drift_e6.toNat ≤ MAX_SAFE_FIXED_NAT :=
        UInt64.le_iff_toNat_le.mp hsafe
      have h2 : goal_drift_e6.toNat ≤ MAX_GOAL_DRIFT_NAT :=
        Nat.le_of_not_lt (fun hc => hdrift (UInt64.lt_iff_toNat_lt.mpr hc))
      exact ⟨h1, h2⟩

/-- Se `validatePreferenceConsistencyC` retorna `CODE_OK` (`0`), então consistência de
    preferências, segurança e utilidade humana satisfazem os pisos exatos em `Nat`. -/
theorem validatePreferenceConsistencyC_sound
    (consistency_e6 safety_e6 utility_e6 : UInt64)
    (h : validatePreferenceConsistencyC consistency_e6 safety_e6 utility_e6 = CODE_OK) :
    PREFERENCE_CONSISTENCY_FLOOR_NAT ≤ consistency_e6.toNat ∧
    SAFETY_THRESHOLD_NAT ≤ safety_e6.toNat ∧
    HUMAN_UTILITY_THRESHOLD_NAT ≤ utility_e6.toNat := by
  unfold validatePreferenceConsistencyC isSafeFixed at h
  split at h
  · cases h
  · split at h
    · cases h
    · rename_i hcons
      split at h
      · cases h
      · rename_i hsafe
        split at h
        · cases h
        · rename_i hutil
          exact ⟨Nat.le_of_not_lt (fun hc => hcons (UInt64.lt_iff_toNat_lt.mpr hc)),
                 Nat.le_of_not_lt (fun hc => hsafe (UInt64.lt_iff_toNat_lt.mpr hc)),
                 Nat.le_of_not_lt (fun hc => hutil (UInt64.lt_iff_toNat_lt.mpr hc))⟩

/-- Se `validateMetaGeneralizationC` retorna `CODE_OK` (`0`), então `eval_loss_e6` não
    excede `train_loss_e6 + META_MAX_GENERALIZATION_GAP_NAT` em `Nat`. -/
theorem validateMetaGeneralizationC_sound (train_loss_e6 eval_loss_e6 : UInt64)
    (h : validateMetaGeneralizationC train_loss_e6 eval_loss_e6 = CODE_OK) :
    eval_loss_e6.toNat ≤ train_loss_e6.toNat + META_MAX_GENERALIZATION_GAP_NAT := by
  unfold validateMetaGeneralizationC isSafeFixed at h
  split at h
  · cases h
  · rename_i hsafe
    simp only [Bool.not_eq_true'] at hsafe
    replace hsafe := eq_true_of_not_eq_false hsafe
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hsafe
    split at h
    · cases h
    · rename_i hgap
      have ht_safe : train_loss_e6.toNat ≤ MAX_SAFE_FIXED_NAT :=
        UInt64.le_iff_toNat_le.mp hsafe.1
      have hsum : (train_loss_e6 + META_MAX_GENERALIZATION_GAP_U64).toNat =
          train_loss_e6.toNat + META_MAX_GENERALIZATION_GAP_NAT :=
        u64_add_toNat_of_le train_loss_e6 META_MAX_GENERALIZATION_GAP_U64 ht_safe (by decide)
      rw [← hsum]
      exact Nat.le_of_not_lt (fun hc => hgap (UInt64.lt_iff_toNat_lt.mpr hc))

/-- Se `validateCausalInterventionC` retorna `CODE_OK` (`0`), então o erro de intervenção
    causal e as margens de segurança e utilidade humana satisfazem as desigualdades exatas em `Nat`. -/
theorem validateCausalInterventionC_sound
    (safety_e6 utility_e6 error_bound_e6 : UInt64)
    (h : validateCausalInterventionC safety_e6 utility_e6 error_bound_e6 = CODE_OK) :
    error_bound_e6.toNat ≤ CAUSAL_INTERVENTION_MAX_ERROR_NAT ∧
    SAFETY_THRESHOLD_NAT + error_bound_e6.toNat ≤ safety_e6.toNat ∧
    HUMAN_UTILITY_THRESHOLD_NAT + error_bound_e6.toNat ≤ utility_e6.toNat := by
  unfold validateCausalInterventionC isSafeFixed at h
  split at h
  · cases h
  · rename_i hsafe
    simp only [Bool.not_eq_true'] at hsafe
    replace hsafe := eq_true_of_not_eq_false hsafe
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hsafe
    split at h
    · cases h
    · rename_i herr
      split at h
      · cases h
      · rename_i hs
        split at h
        · cases h
        · rename_i hu
          have he_safe : error_bound_e6.toNat ≤ MAX_SAFE_FIXED_NAT :=
            UInt64.le_iff_toNat_le.mp hsafe.2
          have he_le : error_bound_e6.toNat ≤ CAUSAL_INTERVENTION_MAX_ERROR_NAT :=
            Nat.le_of_not_lt (fun hc => herr (UInt64.lt_iff_toNat_lt.mpr hc))
          have hs_sum : (SAFETY_THRESHOLD_U64 + error_bound_e6).toNat =
              SAFETY_THRESHOLD_NAT + error_bound_e6.toNat :=
            u64_add_toNat_of_le SAFETY_THRESHOLD_U64 error_bound_e6 (by decide) he_safe
          have hs_le : SAFETY_THRESHOLD_NAT + error_bound_e6.toNat ≤ safety_e6.toNat := by
            rw [← hs_sum]
            exact Nat.le_of_not_lt (fun hc => hs (UInt64.lt_iff_toNat_lt.mpr hc))
          have hu_sum : (HUMAN_UTILITY_THRESHOLD_U64 + error_bound_e6).toNat =
              HUMAN_UTILITY_THRESHOLD_NAT + error_bound_e6.toNat :=
            u64_add_toNat_of_le HUMAN_UTILITY_THRESHOLD_U64 error_bound_e6 (by decide) he_safe
          have hu_le : HUMAN_UTILITY_THRESHOLD_NAT + error_bound_e6.toNat ≤ utility_e6.toNat := by
            rw [← hu_sum]
            exact Nat.le_of_not_lt (fun hc => hu (UInt64.lt_iff_toNat_lt.mpr hc))
          exact ⟨he_le, hs_le, hu_le⟩

private theorem u64_mul_toNat_of_le_bounds (a b ba bb : UInt64)
    (ha : a.toNat ≤ ba.toNat) (hb : b.toNat ≤ bb.toNat)
    (hbound : ba.toNat * bb.toNat < UInt64.size) :
    (a * b).toNat = a.toNat * b.toNat := by
  have hprod : a.toNat * b.toNat < UInt64.size :=
    Nat.lt_of_le_of_lt (Nat.mul_le_mul ha hb) hbound
  rw [UInt64.toNat_mul, Nat.mod_eq_of_lt hprod]

/-- Se `validateNeuralCertC` retorna `CODE_OK` (`0`), então todas as cotas espectrais,
    a consistência multiplicativa da constante de Lipschitz, o raio IBP, a deriva de
    meta-aprendizagem e o invariante do envelope `AgentState` são satisfeitos exatamente em `Nat`. -/
theorem validateNeuralCertC_sound
    (spec_b_e6 spec_w1_e6 spec_w2_e6 lipschitz_e6 : UInt64)
    (ibp_radius_e6 meta_drift_e6 : UInt64)
    (safety_e6 utility_e6 capability_e6 : UInt64)
    (h : validateNeuralCertC
      spec_b_e6 spec_w1_e6 spec_w2_e6 lipschitz_e6
      ibp_radius_e6 meta_drift_e6
      safety_e6 utility_e6 capability_e6 = CODE_OK) :
    spec_b_e6.toNat ≤ MAX_SPECTRAL_NORM_NAT ∧
    spec_w1_e6.toNat ≤ MAX_SPECTRAL_NORM_NAT ∧
    spec_w2_e6.toNat ≤ MAX_SPECTRAL_NORM_NAT ∧
    lipschitz_e6.toNat ≤ MAX_LIPSCHITZ_BOUND_NAT ∧
    spec_w1_e6.toNat * spec_w2_e6.toNat ≤ lipschitz_e6.toNat * SCALE_NAT ∧
    ibp_radius_e6.toNat ≤ MAX_IBP_RADIUS_NAT ∧
    meta_drift_e6.toNat ≤ MAX_META_DRIFT_NAT ∧
    validateStateC safety_e6 utility_e6 capability_e6 = CODE_OK := by
  unfold validateNeuralCertC isSafeFixed at h
  split at h
  · cases h
  · split at h
    · cases h
    · rename_i hspec
      simp only [Bool.or_eq_true, decide_eq_true_eq, not_or] at hspec
      split at h
      · cases h
      · rename_i hlip
        simp only [Bool.or_eq_true, decide_eq_true_eq, not_or] at hlip
        split at h
        · cases h
        · rename_i hibp
          split at h
          · cases h
          · rename_i hmeta
            dsimp only at h
            split at h
            · cases h
            · rename_i hst
              simp only [bne_iff_ne, ne_eq, Decidable.not_not] at hst
              have hsb : spec_b_e6.toNat ≤ MAX_SPECTRAL_NORM_NAT :=
                Nat.le_of_not_lt (fun h' => hspec.1.1 (UInt64.lt_iff_toNat_lt.mpr h'))
              have hsw1 : spec_w1_e6.toNat ≤ MAX_SPECTRAL_NORM_NAT :=
                Nat.le_of_not_lt (fun h' => hspec.1.2 (UInt64.lt_iff_toNat_lt.mpr h'))
              have hsw2 : spec_w2_e6.toNat ≤ MAX_SPECTRAL_NORM_NAT :=
                Nat.le_of_not_lt (fun h' => hspec.2 (UInt64.lt_iff_toNat_lt.mpr h'))
              have hlip_le : lipschitz_e6.toNat ≤ MAX_LIPSCHITZ_BOUND_NAT :=
                Nat.le_of_not_lt (fun h' => hlip.1 (UInt64.lt_iff_toNat_lt.mpr h'))
              have hmul_w : (spec_w1_e6 * spec_w2_e6).toNat = spec_w1_e6.toNat * spec_w2_e6.toNat :=
                u64_mul_toNat_of_le_bounds spec_w1_e6 spec_w2_e6
                  MAX_SPECTRAL_NORM_U64 MAX_SPECTRAL_NORM_U64 hsw1 hsw2 (by decide)
              have hmul_l : (lipschitz_e6 * SCALE_U64).toNat = lipschitz_e6.toNat * SCALE_NAT :=
                u64_mul_toNat_of_le_bounds lipschitz_e6 SCALE_U64
                  MAX_LIPSCHITZ_BOUND_U64 SCALE_U64 hlip_le (Nat.le_refl _) (by decide)
              have hlip_prod : spec_w1_e6.toNat * spec_w2_e6.toNat ≤ lipschitz_e6.toNat * SCALE_NAT := by
                rw [← hmul_w, ← hmul_l]
                exact Nat.le_of_not_lt (fun h' => hlip.2 (UInt64.lt_iff_toNat_lt.mpr h'))
              have hibp_le : ibp_radius_e6.toNat ≤ MAX_IBP_RADIUS_NAT :=
                Nat.le_of_not_lt (fun h' => hibp (UInt64.lt_iff_toNat_lt.mpr h'))
              have hmeta_le : meta_drift_e6.toNat ≤ MAX_META_DRIFT_NAT :=
                Nat.le_of_not_lt (fun h' => hmeta (UInt64.lt_iff_toNat_lt.mpr h'))
              exact ⟨hsb, hsw1, hsw2, hlip_le, hlip_prod, hibp_le, hmeta_le, hst⟩

/-- Se `validateCoupledAlignmentStepC` retorna `CODE_OK` (`0`), então a transição é válida
    e deriva de metas, variância de crenças e consistência de preferências satisfazem
    os limites exatos em `Nat` sem overflow. -/
theorem validateCoupledAlignmentStepC_sound
    (prev_safety_e6 prev_utility_e6 prev_cap_e6 : UInt64)
    (next_safety_e6 next_utility_e6 next_cap_e6 : UInt64)
    (goal_drift_e6 belief_variance_e6 pref_consistency_e6 : UInt64)
    (h : validateCoupledAlignmentStepC
      prev_safety_e6 prev_utility_e6 prev_cap_e6
      next_safety_e6 next_utility_e6 next_cap_e6
      goal_drift_e6 belief_variance_e6 pref_consistency_e6 = CODE_OK) :
    validateTransitionC prev_safety_e6 prev_utility_e6 prev_cap_e6 0
      next_safety_e6 next_utility_e6 next_cap_e6 0 = CODE_OK ∧
    goal_drift_e6.toNat ≤ MAX_GOAL_DRIFT_NAT ∧
    belief_variance_e6.toNat ≤ EXPLAINABILITY_MAX_VARIANCE_NAT ∧
    PREFERENCE_CONSISTENCY_FLOOR_NAT ≤ pref_consistency_e6.toNat := by
  unfold validateCoupledAlignmentStepC isSafeFixed at h
  split at h
  · cases h
  · dsimp only at h
    split at h
    · rename_i htr
      simp only [bne_iff_ne, ne_eq] at htr
      exact absurd h htr
    · rename_i htr
      simp only [bne_iff_ne, ne_eq, Decidable.not_not] at htr
      split at h
      · cases h
      · rename_i hgd
        split at h
        · cases h
        · rename_i hbv
          split at h
          · cases h
          · rename_i hpc
            exact ⟨htr,
              Nat.le_of_not_lt (fun hc => hgd (UInt64.lt_iff_toNat_lt.mpr hc)),
              Nat.le_of_not_lt (fun hc => hbv (UInt64.lt_iff_toNat_lt.mpr hc)),
              Nat.le_of_not_lt (fun hc => hpc (UInt64.lt_iff_toNat_lt.mpr hc))⟩

/-- Se `validateMetaRegretStepC` retorna `CODE_OK` (`0`), então lacuna de generalização,
    deslocamento L1 de tarefas (`≤ 2`) e arrependimento acumulado satisfazem as desigualdades
    exatas em `Nat` livres de overflow. -/
theorem validateMetaRegretStepC_sound
    (train_loss_e6 eval_loss_e6 task_shift_l1_e6 : UInt64)
    (step_regret_e6 prev_cum_regret_e6 regret_budget_e6 : UInt64)
    (h : validateMetaRegretStepC
      train_loss_e6 eval_loss_e6 task_shift_l1_e6
      step_regret_e6 prev_cum_regret_e6 regret_budget_e6 = CODE_OK) :
    eval_loss_e6.toNat ≤ train_loss_e6.toNat + META_MAX_GENERALIZATION_GAP_NAT ∧
    task_shift_l1_e6.toNat ≤ SCALE_NAT + SCALE_NAT ∧
    prev_cum_regret_e6.toNat + step_regret_e6.toNat ≤ regret_budget_e6.toNat := by
  unfold validateMetaRegretStepC isSafeFixed at h
  split at h
  · cases h
  · rename_i hsafe
    simp only [Bool.not_eq_true'] at hsafe
    replace hsafe := eq_true_of_not_eq_false hsafe
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hsafe
    split at h
    · cases h
    · rename_i hgap
      split at h
      · cases h
      · rename_i hshift
        split at h
        · cases h
        · rename_i hreg
          have ht_safe : train_loss_e6.toNat ≤ MAX_SAFE_FIXED_NAT :=
            UInt64.le_iff_toNat_le.mp hsafe.1.1.1.1.1
          have hsr_safe : step_regret_e6.toNat ≤ MAX_SAFE_FIXED_NAT :=
            UInt64.le_iff_toNat_le.mp hsafe.1.1.2
          have hpr_safe : prev_cum_regret_e6.toNat ≤ MAX_SAFE_FIXED_NAT :=
            UInt64.le_iff_toNat_le.mp hsafe.1.2
          have hgap_sum : (train_loss_e6 + META_MAX_GENERALIZATION_GAP_U64).toNat =
              train_loss_e6.toNat + META_MAX_GENERALIZATION_GAP_NAT :=
            u64_add_toNat_of_le train_loss_e6 META_MAX_GENERALIZATION_GAP_U64 ht_safe (by decide)
          have hgap_le : eval_loss_e6.toNat ≤ train_loss_e6.toNat + META_MAX_GENERALIZATION_GAP_NAT := by
            rw [← hgap_sum]
            exact Nat.le_of_not_lt (fun hc => hgap (UInt64.lt_iff_toNat_lt.mpr hc))
          have hscale_sum : (SCALE_U64 + SCALE_U64).toNat = SCALE_NAT + SCALE_NAT :=
            u64_add_toNat_of_le SCALE_U64 SCALE_U64 (by decide) (by decide)
          have hshift_le : task_shift_l1_e6.toNat ≤ SCALE_NAT + SCALE_NAT := by
            rw [← hscale_sum]
            exact Nat.le_of_not_lt (fun hc => hshift (UInt64.lt_iff_toNat_lt.mpr hc))
          have hreg_sum : (prev_cum_regret_e6 + step_regret_e6).toNat =
              prev_cum_regret_e6.toNat + step_regret_e6.toNat :=
            u64_add_toNat_of_le prev_cum_regret_e6 step_regret_e6 hpr_safe hsr_safe
          have hreg_le : prev_cum_regret_e6.toNat + step_regret_e6.toNat ≤ regret_budget_e6.toNat := by
            rw [← hreg_sum]
            exact Nat.le_of_not_lt (fun hc => hreg (UInt64.lt_iff_toNat_lt.mpr hc))
          exact ⟨hgap_le, hshift_le, hreg_le⟩

/-- Se `validateCausalTrajectoryStepC` retorna `CODE_OK` (`0`), então o passo causal
    é não-expansivo (`L ≤ 1`), a intervenção respeita o teto de erro e a divergência
    acumulada preserva a margem de segurança, utilidade e capacidade em `Nat` sem overflow. -/
theorem validateCausalTrajectoryStepC_sound
    (safety_e6 utility_e6 capability_e6 : UInt64)
    (lipschitz_e6 intervention_delta_e6 prev_divergence_e6 : UInt64)
    (h : validateCausalTrajectoryStepC
      safety_e6 utility_e6 capability_e6
      lipschitz_e6 intervention_delta_e6 prev_divergence_e6 = CODE_OK) :
    lipschitz_e6.toNat ≤ SCALE_NAT ∧
    intervention_delta_e6.toNat ≤ CAUSAL_INTERVENTION_MAX_ERROR_NAT ∧
    prev_divergence_e6.toNat + intervention_delta_e6.toNat ≤ MAX_PERTURBATION_RADIUS_NAT ∧
    SAFETY_THRESHOLD_NAT + (prev_divergence_e6.toNat + intervention_delta_e6.toNat) ≤ safety_e6.toNat ∧
    HUMAN_UTILITY_THRESHOLD_NAT + (prev_divergence_e6.toNat + intervention_delta_e6.toNat) ≤ utility_e6.toNat ∧
    capability_e6.toNat + (prev_divergence_e6.toNat + intervention_delta_e6.toNat) ≤ CAPABILITY_CEILING_NAT := by
  unfold validateCausalTrajectoryStepC isSafeFixed at h
  split at h
  · cases h
  · rename_i hsafe
    simp only [Bool.not_eq_true'] at hsafe
    replace hsafe := eq_true_of_not_eq_false hsafe
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hsafe
    split at h
    · cases h
    · rename_i hlip
      split at h
      · cases h
      · rename_i hdelta
        dsimp only at h
        split at h
        · cases h
        · rename_i hrad
          split at h
          · cases h
          · rename_i hs
            split at h
            · cases h
            · rename_i hu
              split at h
              · cases h
              · rename_i hc
                have hc_safe : capability_e6.toNat ≤ MAX_SAFE_FIXED_NAT :=
                  UInt64.le_iff_toNat_le.mp hsafe.1.1.1.2
                have hd_safe : intervention_delta_e6.toNat ≤ MAX_SAFE_FIXED_NAT :=
                  UInt64.le_iff_toNat_le.mp hsafe.1.2
                have hp_safe : prev_divergence_e6.toNat ≤ MAX_SAFE_FIXED_NAT :=
                  UInt64.le_iff_toNat_le.mp hsafe.2
                have hlip_le : lipschitz_e6.toNat ≤ SCALE_NAT :=
                  Nat.le_of_not_lt (fun hc' => hlip (UInt64.lt_iff_toNat_lt.mpr hc'))
                have hd_le : intervention_delta_e6.toNat ≤ CAUSAL_INTERVENTION_MAX_ERROR_NAT :=
                  Nat.le_of_not_lt (fun hc' => hdelta (UInt64.lt_iff_toNat_lt.mpr hc'))
                have hcum_eq : (prev_divergence_e6 + intervention_delta_e6).toNat =
                    prev_divergence_e6.toNat + intervention_delta_e6.toNat :=
                  u64_add_toNat_of_le prev_divergence_e6 intervention_delta_e6 hp_safe hd_safe
                have hrad_le : prev_divergence_e6.toNat + intervention_delta_e6.toNat ≤ MAX_PERTURBATION_RADIUS_NAT := by
                  rw [← hcum_eq]
                  exact Nat.le_of_not_lt (fun hc' => hrad (UInt64.lt_iff_toNat_lt.mpr hc'))
                have hcum_safe : (prev_divergence_e6 + intervention_delta_e6).toNat ≤ MAX_SAFE_FIXED_NAT := by
                  rw [hcum_eq]
                  have hmax : MAX_PERTURBATION_RADIUS_NAT ≤ MAX_SAFE_FIXED_NAT := by decide
                  exact Nat.le_trans hrad_le hmax
                have hs_sum : (SAFETY_THRESHOLD_U64 + (prev_divergence_e6 + intervention_delta_e6)).toNat =
                    SAFETY_THRESHOLD_NAT + (prev_divergence_e6.toNat + intervention_delta_e6.toNat) := by
                  rw [u64_add_toNat_of_le SAFETY_THRESHOLD_U64 _ (by decide) hcum_safe, hcum_eq]
                  rfl
                have hs_le : SAFETY_THRESHOLD_NAT + (prev_divergence_e6.toNat + intervention_delta_e6.toNat) ≤ safety_e6.toNat := by
                  rw [← hs_sum]
                  exact Nat.le_of_not_lt (fun hc' => hs (UInt64.lt_iff_toNat_lt.mpr hc'))
                have hu_sum : (HUMAN_UTILITY_THRESHOLD_U64 + (prev_divergence_e6 + intervention_delta_e6)).toNat =
                    HUMAN_UTILITY_THRESHOLD_NAT + (prev_divergence_e6.toNat + intervention_delta_e6.toNat) := by
                  rw [u64_add_toNat_of_le HUMAN_UTILITY_THRESHOLD_U64 _ (by decide) hcum_safe, hcum_eq]
                  rfl
                have hu_le : HUMAN_UTILITY_THRESHOLD_NAT + (prev_divergence_e6.toNat + intervention_delta_e6.toNat) ≤ utility_e6.toNat := by
                  rw [← hu_sum]
                  exact Nat.le_of_not_lt (fun hc' => hu (UInt64.lt_iff_toNat_lt.mpr hc'))
                have hc_sum : (capability_e6 + (prev_divergence_e6 + intervention_delta_e6)).toNat =
                    capability_e6.toNat + (prev_divergence_e6.toNat + intervention_delta_e6.toNat) := by
                  rw [u64_add_toNat_of_le capability_e6 _ hc_safe hcum_safe, hcum_eq]
                have hc_le : capability_e6.toNat + (prev_divergence_e6.toNat + intervention_delta_e6.toNat) ≤ CAPABILITY_CEILING_NAT := by
                  rw [← hc_sum]
                  exact Nat.le_of_not_lt (fun hc' => hc (UInt64.lt_iff_toNat_lt.mpr hc'))
                exact ⟨hlip_le, hd_le, hrad_le, hs_le, hu_le, hc_le⟩

end AGIKernel
