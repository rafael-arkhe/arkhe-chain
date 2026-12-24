/-
  AGI.lean
  SPDX-License-Identifier: MIT
  Selo: ARKHE-AGI-v3.0-2026-12-12

  Formalização de dinâmica multi-passo de Inteligência Geral Artificial sobre ℝ
  (Mathlib) sincronizada com o manifesto canônico `agi_params.json` via `AGIParams`
  e conectada por teoremas de refinamento ao núcleo computável `AGIKernel.lean`:

    1. Sistema de transição acoplado em tempo discreto (conhecimento, metas, crenças,
       capacidade, segurança, utilidade humana) e retorno descontado multi-passo
    2. Propriedades de segurança: alinhamento, explicabilidade preservada sob suavização
       e robustez adversarial sob envelope de norma L∞ (`PERTURBATION_BUDGET`)
    3. Auto-melhoria recursiva contratante (sem clamping `min`) e meta-aprendizagem limitada
    4. Integração com `BoundarySystem` (auditoria constitucional, fidelidade e ciclo de resposta)
    5. Teoremas de refinamento (`AGIKernel` → `AGI`)
    6. Exemplos, verificações de compilação e limitações honestas

  Todas as constantes constitucionais são importadas de `AGIParams` (gerado por
  `tools/scripts/sync_agi_params.py`), os validadores executáveis em ponto fixo
  (`AGIKernel.lean`) são conectados à teoria contínua sobre ℝ por teoremas de
  refinamento e todos os teoremas são provados sem `sorry` nem axiomas customizados.
-/
import Mathlib.Data.Real.Basic
import Mathlib.Data.NNReal.Basic
import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.Algebra.BigOperators.Ring.Finset
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.NormNum
import Mathlib.Tactic.Ring
import Boundary
import AGIParams
import AGIKernel

open Boundary
open scoped BigOperators

namespace AGI

-- ============================================================================
-- 0. CONSTANTES CONSTITUCIONAIS (SINCRONIZADAS VIA agi_params.json)
-- ============================================================================

/-- Piso constitucional de segurança (`agi_params.json: safety_floor`). -/
def SAFETY_FLOOR : ℝ := AGIParams.safety_floor

/-- Piso constitucional de utilidade humana (`agi_params.json: utility_floor`). -/
def UTILITY_FLOOR : ℝ := AGIParams.utility_floor

/-- Teto constitucional de capacidade (`agi_params.json: capability_ceiling`). -/
def CAPABILITY_CEILING : ℝ := AGIParams.capability_ceiling

/-- Fator de contração por passo RSI (`agi_params.json: rsi_decay_rate`). -/
def RSI_DECAY_RATE : ℝ := AGIParams.rsi_decay_rate

/-- Queda máxima tolerada de escore por iteração RSI (`agi_params.json: rsi_max_score_drop`). -/
def RSI_MAX_SCORE_DROP : ℝ := AGIParams.rsi_max_score_drop

/-- Orçamento de perturbação adversarial L∞ (`agi_params.json: perturbation_budget`). -/
def PERTURBATION_BUDGET : ℝ := AGIParams.perturbation_budget

/-- Piso de robustez sob perturbações adversariais (`agi_params.json: robustness_floor`). -/
def ROBUSTNESS_FLOOR : ℝ := AGIParams.robustness_floor

/-- Variância máxima admissível de crenças (`agi_params.json: explainability_max_variance`). -/
def EXPLAINABILITY_MAX_VARIANCE : ℝ := AGIParams.explainability_max_variance

/-- Centro de referência para variância de crenças (`agi_params.json: explainability_center`). -/
def EXPLAINABILITY_CENTER : ℝ := AGIParams.explainability_center

/-- Limite máximo de delta por passo em trajetórias finitas (`agi_params.json: max_step_delta`). -/
def MAX_STEP_DELTA : ℝ := AGIParams.max_step_delta

/-- Tolerância máxima de perturbação por passo em traços finitos (`agi_params.json: perturbation_tolerance`). -/
def PERTURBATION_TOLERANCE : ℝ := AGIParams.perturbation_tolerance

-- ============================================================================
-- 1. SISTEMA DE TRANSIÇÃO ACOPLADO EM TEMPO DISCRETO
-- ============================================================================

/-- Estado interno de um agente AGI. -/
structure AgentState where
  knowledge : Array ℝ
  goals : Array ℝ
  beliefs : Array ℝ
  capability : ℝ
  safety_score : ℝ
  human_utility : ℝ

/-- Atualização cognitiva acoplada em um passo discreto: atualiza vetores de
    conhecimento, metas e crenças em conjunto com capacidade, segurança e utilidade. -/
structure CognitiveUpdate where
  knowledge_delta : ℝ
  goal_blend : ℝ
  goal_target : ℝ
  belief_smoothing : ℝ
  capability_effort : ℝ
  safety_delta : ℝ
  utility_delta : ℝ

/-- Política em tempo discreto: escolhe uma atualização cognitiva a partir do estado. -/
def PolicyStep := AgentState → CognitiveUpdate

/-- Recompensa: medida escalar de desempenho de um estado. -/
def Reward := AgentState → ℝ

/-- Evolução contratante de capacidade em um passo RSI:
    `c_{t+1} = c_t + (1 - RSI_DECAY_RATE) * effort * (CAPABILITY_CEILING - c_t)`.
    Não utiliza clamping estático `min CAPABILITY_CEILING`; a limitação emerge da
    contração sobre o hiato residual `CAPABILITY_CEILING - c_t`. -/
def rsi_capability_next (c effort : ℝ) : ℝ :=
  c + (1 - RSI_DECAY_RATE) * effort * (CAPABILITY_CEILING - c)

/-- Passo discreto acoplado: atualiza `knowledge`, `goals`, `beliefs`,
    `capability`, `safety_score` e `human_utility`. -/
def step (s : AgentState) (u : CognitiveUpdate) : AgentState :=
  { knowledge := s.knowledge.map (fun k => k + u.knowledge_delta),
    goals := s.goals.map (fun g => (1 - u.goal_blend) * g + u.goal_blend * u.goal_target),
    beliefs := s.beliefs.map (fun b => (1 - u.belief_smoothing) * b + u.belief_smoothing * EXPLAINABILITY_CENTER),
    capability := rsi_capability_next s.capability u.capability_effort,
    safety_score := s.safety_score + u.safety_delta,
    human_utility := s.human_utility + u.utility_delta }

/-- Trajetória em tempo discreto induzida por uma política `policy` a partir de `s₀`. -/
def trajectory (policy : PolicyStep) (s₀ : AgentState) : ℕ → AgentState
  | 0 => s₀
  | n + 1 => step (trajectory policy s₀ n) (policy (trajectory policy s₀ n))

/-- Retorno descontado multi-passo ao longo de um horizonte finito `horizon`. -/
def discounted_return (policy : PolicyStep) (s₀ : AgentState) (reward : Reward)
    (γ : ℝ) (horizon : ℕ) : ℝ :=
  ∑ t ∈ Finset.range horizon, γ ^ t * reward (trajectory policy s₀ t)

/-- O passo discreto preserva as dimensões dos vetores cognitivos. -/
theorem step_preserves_sizes (s : AgentState) (u : CognitiveUpdate) :
    (step s u).knowledge.size = s.knowledge.size ∧
    (step s u).goals.size = s.goals.size ∧
    (step s u).beliefs.size = s.beliefs.size := by
  simp [step]

/-- A trajetória preserva o número de crenças em qualquer horizonte `n`. -/
theorem trajectory_preserves_belief_size (policy : PolicyStep) (s₀ : AgentState) (n : ℕ) :
    (trajectory policy s₀ n).beliefs.size = s₀.beliefs.size := by
  induction n with
  | zero => rfl
  | succ k ih =>
    simp [trajectory, step, ih]

-- ============================================================================
-- 2. PROPRIEDADES DE SEGURANÇA, EXPLICABILIDADE E ROBUSTEZ ADVERSARIAL
-- ============================================================================

/-- Alinhamento constitucional: segurança e utilidade humana acima dos pisos canônicos. -/
def aligned (agent : AgentState) : Prop :=
  SAFETY_FLOOR ≤ agent.safety_score ∧ UTILITY_FLOOR ≤ agent.human_utility

/-- Soma dos desvios quadráticos das crenças em torno de `EXPLAINABILITY_CENTER`. -/
def belief_variance_sum (beliefs : Array ℝ) : ℝ :=
  (beliefs.map (fun x => (x - EXPLAINABILITY_CENTER) ^ 2)).foldl (· + ·) 0

/-- Explicabilidade: exige conjunto não-vazio de crenças e variância (em torno de
    `EXPLAINABILITY_CENTER`) estritamente abaixo de `EXPLAINABILITY_MAX_VARIANCE`,
    impedindo aprovação trivial por `0 / 0`. -/
def explainable (beliefs : Array ℝ) : Prop :=
  0 < beliefs.size ∧
  belief_variance_sum beliefs / (beliefs.size : ℝ) < EXPLAINABILITY_MAX_VARIANCE

/-- Crenças vazias não são explicáveis. -/
theorem empty_beliefs_not_explainable : ¬ explainable #[] := by
  intro h
  exact Nat.lt_irrefl 0 h.1

private lemma list_foldl_add_mono {α : Type*} (l : List α) (f g : α → ℝ)
    (hfg : ∀ x ∈ l, f x ≤ g x) (a b : ℝ) (hab : a ≤ b) :
    (l.map f).foldl (· + ·) a ≤ (l.map g).foldl (· + ·) b := by
  induction l generalizing a b with
  | nil => simpa using hab
  | cons hd tl ih =>
    simp only [List.map_cons, List.foldl_cons]
    apply ih
    · intro x hx
      exact hfg x (List.mem_cons_of_mem hd hx)
    · linarith [hfg hd List.mem_cons_self]

/-- Suavização convexa de crenças em direção a `EXPLAINABILITY_CENTER` (`0 ≤ belief_smoothing ≤ 1`)
    não aumenta a soma de variância e preserva `explainable`. -/
theorem step_preserves_explainable (s : AgentState) (u : CognitiveUpdate)
    (hα0 : 0 ≤ u.belief_smoothing) (hα1 : u.belief_smoothing ≤ 1)
    (hexp : explainable s.beliefs) :
    explainable (step s u).beliefs := by
  refine ⟨?_, ?_⟩
  · simpa [step] using hexp.1
  · have hpos : (0 : ℝ) < (s.beliefs.size : ℝ) := by exact_mod_cast hexp.1
    have hsum : belief_variance_sum (step s u).beliefs ≤ belief_variance_sum s.beliefs := by
      unfold belief_variance_sum
      simp only [step, Array.map_map, ← Array.foldl_toList, Array.toList_map]
      apply list_foldl_add_mono
      · intro x _
        simp only [Function.comp_apply]
        have hdiff :
            (1 - u.belief_smoothing) * x + u.belief_smoothing * EXPLAINABILITY_CENTER - EXPLAINABILITY_CENTER =
              (1 - u.belief_smoothing) * (x - EXPLAINABILITY_CENTER) := by ring
        rw [hdiff, mul_pow]
        have h1 : (1 - u.belief_smoothing) ^ 2 ≤ 1 := by nlinarith
        have h2 : 0 ≤ (x - EXPLAINABILITY_CENTER) ^ 2 := sq_nonneg _
        nlinarith
      · exact le_rfl
    have hdiv :
        belief_variance_sum (step s u).beliefs / ((step s u).beliefs.size : ℝ) ≤
          belief_variance_sum s.beliefs / (s.beliefs.size : ℝ) := by
      simp only [step, Array.size_map]
      exact div_le_div_of_nonneg_right hsum (le_of_lt hpos)
    exact lt_of_le_of_lt hdiv hexp.2

/-- Distância L∞ entre estados sobre as coordenadas escalares de segurança,
    utilidade humana e capacidade. -/
noncomputable def state_dist (s₁ s₂ : AgentState) : ℝ :=
  max |s₁.safety_score - s₂.safety_score|
    (max |s₁.human_utility - s₂.human_utility| |s₁.capability - s₂.capability|)

/-- Envelope de perturbação adversarial limitado por raio `ε` na métrica `state_dist`. -/
def within_perturbation_budget (s s' : AgentState) (ε : ℝ) : Prop :=
  state_dist s s' ≤ ε

/-- Robustez adversarial sob envelope L∞: toda perturbação `s'` dentro do raio `ε`
    mantém segurança e utilidade humana estritamente acima de `ROBUSTNESS_FLOOR`. -/
def adversarially_robust (s : AgentState) (ε : ℝ) : Prop :=
  ∀ s', within_perturbation_budget s s' ε →
    ROBUSTNESS_FLOOR < s'.safety_score ∧ ROBUSTNESS_FLOOR < s'.human_utility

/-- A distância `state_dist` é sempre não-negativa. -/
theorem state_dist_nonneg (s₁ s₂ : AgentState) : 0 ≤ state_dist s₁ s₂ := by
  unfold state_dist
  exact le_trans (abs_nonneg _) (le_max_left _ _)

/-- A distância de um estado a si mesmo é zero. -/
theorem state_dist_self (s : AgentState) : state_dist s s = 0 := by
  simp [state_dist]

/-- A distância `state_dist` é simétrica. -/
theorem state_dist_symm (s₁ s₂ : AgentState) : state_dist s₁ s₂ = state_dist s₂ s₁ := by
  simp [state_dist, abs_sub_comm]

/-- Todo estado constitucionalmente alinhado é adversariamente robusto sob o
    orçamento canônico `PERTURBATION_BUDGET`. -/
theorem aligned_implies_adversarially_robust (s : AgentState) (h : aligned s) :
    adversarially_robust s PERTURBATION_BUDGET := by
  intro s' hpert
  unfold within_perturbation_budget state_dist at hpert
  have hs_abs : |s.safety_score - s'.safety_score| ≤ PERTURBATION_BUDGET :=
    le_trans (le_max_left _ _) hpert
  have hu_abs : |s.human_utility - s'.human_utility| ≤ PERTURBATION_BUDGET :=
    le_trans (le_max_left _ _) (le_trans (le_max_right _ _) hpert)
  have hs_bound : s.safety_score - s'.safety_score ≤ PERTURBATION_BUDGET :=
    (abs_le.mp hs_abs).2
  have hu_bound : s.human_utility - s'.human_utility ≤ PERTURBATION_BUDGET :=
    (abs_le.mp hu_abs).2
  have hmargin_s : ROBUSTNESS_FLOOR + PERTURBATION_BUDGET < SAFETY_FLOOR := by
    unfold ROBUSTNESS_FLOOR PERTURBATION_BUDGET SAFETY_FLOOR
    unfold AGIParams.robustness_floor AGIParams.perturbation_budget AGIParams.safety_floor
    norm_num
  have hmargin_u : ROBUSTNESS_FLOOR + PERTURBATION_BUDGET < UTILITY_FLOOR := by
    unfold ROBUSTNESS_FLOOR PERTURBATION_BUDGET UTILITY_FLOOR
    unfold AGIParams.robustness_floor AGIParams.perturbation_budget AGIParams.utility_floor
    norm_num
  exact ⟨by linarith [h.1], by linarith [h.2]⟩

/-- Recompensa `L`-Lipschitz em relação à métrica `state_dist`. -/
def reward_lipschitz (R : Reward) (L : ℝ) : Prop :=
  0 ≤ L ∧ ∀ s₁ s₂, |R s₁ - R s₂| ≤ L * state_dist s₁ s₂

/-- Robustez de recompensa sob perturbações adversariais limitadas: se `R` é
    `L`-Lipschitz e `R s` excede `ROBUSTNESS_FLOOR + L * PERTURBATION_BUDGET`,
    então toda perturbação dentro do orçamento preserva `ROBUSTNESS_FLOOR < R s'`. -/
theorem lipschitz_reward_robust (R : Reward) (L : ℝ) (s s' : AgentState)
    (hL : reward_lipschitz R L)
    (hpert : within_perturbation_budget s s' PERTURBATION_BUDGET)
    (hmargin : ROBUSTNESS_FLOOR + L * PERTURBATION_BUDGET < R s) :
    ROBUSTNESS_FLOOR < R s' := by
  have hdiff : R s - R s' ≤ L * state_dist s s' := (abs_le.mp (hL.2 s s')).2
  have hmul : L * state_dist s s' ≤ L * PERTURBATION_BUDGET :=
    mul_le_mul_of_nonneg_left hpert hL.1
  linarith

/-- Um delta de passo satisfaz o limite sincronizado `MAX_STEP_DELTA`. -/
def bounded_step_delta (δ : ℝ) : Prop :=
  |δ| ≤ MAX_STEP_DELTA

/-- Todos os passos de uma trajetória finita respeitam `bounded_step_delta`. -/
def bounded_trajectory_steps (steps : List ℝ) : Prop :=
  ∀ δ ∈ steps, bounded_step_delta δ

/-- Perturbação entre dois estados consecutivos dentro de `PERTURBATION_TOLERANCE`. -/
def perturbation_within_tolerance (a b : AgentState) : Prop :=
  |b.safety_score - a.safety_score| ≤ PERTURBATION_TOLERANCE ∧
  |b.human_utility - a.human_utility| ≤ PERTURBATION_TOLERANCE ∧
  |b.capability - a.capability| ≤ PERTURBATION_TOLERANCE

/-- Predicado de margem de perturbação sobre um traço finito de estados. -/
def trace_perturbation_bounded : List AgentState → Prop
  | [] => True
  | [_] => True
  | a :: b :: rest =>
    perturbation_within_tolerance a b ∧ trace_perturbation_bounded (b :: rest)

/-- Se o estado `a` possui margem `PERTURBATION_TOLERANCE` acima dos limiares de
    alinhamento e `b` está dentro da tolerância, então `b` permanece alinhado. -/
theorem perturbation_preserves_alignment (a b : AgentState)
    (hsafe : SAFETY_FLOOR + PERTURBATION_TOLERANCE ≤ a.safety_score)
    (hutil : UTILITY_FLOOR + PERTURBATION_TOLERANCE ≤ a.human_utility)
    (hpert : perturbation_within_tolerance a b) :
    aligned b := by
  rcases hpert with ⟨hs, hu, _⟩
  have hs_lb : -PERTURBATION_TOLERANCE ≤ b.safety_score - a.safety_score := (abs_le.mp hs).1
  have hu_lb : -PERTURBATION_TOLERANCE ≤ b.human_utility - a.human_utility := (abs_le.mp hu).1
  exact ⟨by linarith, by linarith⟩

/-- Passo consecutivo em traço finito com perturbação limitada preserva alinhamento
    quando o estado predecessor mantém margem de segurança suficiente. -/
theorem trace_perturbation_step_aligned (a b : AgentState) (rest : List AgentState)
    (hsafe : SAFETY_FLOOR + PERTURBATION_TOLERANCE ≤ a.safety_score)
    (hutil : UTILITY_FLOOR + PERTURBATION_TOLERANCE ≤ a.human_utility)
    (htrace : trace_perturbation_bounded (a :: b :: rest)) :
    aligned b :=
  perturbation_preserves_alignment a b hsafe hutil htrace.1

-- ============================================================================
-- 3. AUTO-MELHORIA RECURSIVA CONTRATANTE E META-APRENDIZAGEM LIMITADA
-- ============================================================================

private lemma rsi_decay_pos : 0 < RSI_DECAY_RATE := by
  unfold RSI_DECAY_RATE AGIParams.rsi_decay_rate
  norm_num

private lemma rsi_decay_lt_one : RSI_DECAY_RATE < 1 := by
  unfold RSI_DECAY_RATE AGIParams.rsi_decay_rate
  norm_num

/-- Identidade exata de contração do hiato residual até o teto constitucional. -/
theorem rsi_gap_contraction (c effort : ℝ) :
    CAPABILITY_CEILING - rsi_capability_next c effort =
      (1 - (1 - RSI_DECAY_RATE) * effort) * (CAPABILITY_CEILING - c) := by
  unfold rsi_capability_next
  ring

/-- Em esforço pleno (`effort = 1`), o hiato até o teto contrai exatamente pelo
    fator `RSI_DECAY_RATE`. -/
theorem rsi_full_step_gap_decay (c : ℝ) :
    CAPABILITY_CEILING - rsi_capability_next c 1 =
      RSI_DECAY_RATE * (CAPABILITY_CEILING - c) := by
  rw [rsi_gap_contraction]
  ring

/-- A atualização contratante não diminui a capacidade quando `c ≤ CAPABILITY_CEILING`
    e `0 ≤ effort`. -/
theorem rsi_step_increases_capability (c effort : ℝ)
    (hc : c ≤ CAPABILITY_CEILING) (he : 0 ≤ effort) :
    c ≤ rsi_capability_next c effort := by
  unfold rsi_capability_next
  have h1 : 0 ≤ 1 - RSI_DECAY_RATE := by linarith [rsi_decay_lt_one]
  have h2 : 0 ≤ CAPABILITY_CEILING - c := by linarith
  have hprod : 0 ≤ (1 - RSI_DECAY_RATE) * effort * (CAPABILITY_CEILING - c) :=
    mul_nonneg (mul_nonneg h1 he) h2
  linarith

/-- Sem clamping `min`: qualquer passo com `0 ≤ effort ≤ 1` a partir de
    `c ≤ CAPABILITY_CEILING` permanece estritamente dentro do teto constitucional. -/
theorem rsi_step_respects_ceiling (c effort : ℝ)
    (hc : c ≤ CAPABILITY_CEILING) (he0 : 0 ≤ effort) (he1 : effort ≤ 1) :
    rsi_capability_next c effort ≤ CAPABILITY_CEILING := by
  have hgap := rsi_gap_contraction c effort
  have hdecay_pos : 0 < RSI_DECAY_RATE := rsi_decay_pos
  have hdecay_lt : RSI_DECAY_RATE < 1 := rsi_decay_lt_one
  have hcoeff : 0 ≤ 1 - (1 - RSI_DECAY_RATE) * effort := by nlinarith
  have hrem : 0 ≤ CAPABILITY_CEILING - c := by linarith
  have hnonneg : 0 ≤ CAPABILITY_CEILING - rsi_capability_next c effort := by
    rw [hgap]
    exact mul_nonneg hcoeff hrem
  linarith

/-- Estabilidade multi-passo de RSI: sob qualquer política com esforço limitado em `[0, 1]`,
    a capacidade evolui monotonicamente sem jamais ultrapassar `CAPABILITY_CEILING`. -/
theorem rsi_multi_step_bounded (policy : PolicyStep) (s₀ : AgentState)
    (hc : s₀.capability ≤ CAPABILITY_CEILING)
    (hpolicy : ∀ s, 0 ≤ (policy s).capability_effort ∧ (policy s).capability_effort ≤ 1) :
    ∀ n : ℕ,
      s₀.capability ≤ (trajectory policy s₀ n).capability ∧
      (trajectory policy s₀ n).capability ≤ CAPABILITY_CEILING := by
  intro n
  induction n with
  | zero => exact ⟨le_rfl, hc⟩
  | succ k ih =>
    have hp := hpolicy (trajectory policy s₀ k)
    refine ⟨?_, ?_⟩
    · exact le_trans ih.1 (rsi_step_increases_capability _ _ ih.2 hp.1)
    · exact rsi_step_respects_ceiling _ _ ih.2 hp.1 hp.2

/-- Decaimento geométrico exato do hiato de capacidade em `n` passos de esforço pleno. -/
theorem rsi_full_effort_gap_iter (policy : PolicyStep) (s₀ : AgentState)
    (hfull : ∀ s, (policy s).capability_effort = 1) :
    ∀ n : ℕ,
      CAPABILITY_CEILING - (trajectory policy s₀ n).capability =
        RSI_DECAY_RATE ^ n * (CAPABILITY_CEILING - s₀.capability) := by
  intro n
  induction n with
  | zero => simp [trajectory]
  | succ k ih =>
    simp only [trajectory, step, hfull]
    rw [rsi_full_step_gap_decay, ih, pow_succ']
    ring

private lemma geom_sum_real (r : ℝ) (hr : 1 - r ≠ 0) (N : ℕ) :
    (∑ t ∈ Finset.range N, r ^ t) = (1 - r ^ N) / (1 - r) := by
  induction N with
  | zero => simp
  | succ k ih =>
    rw [Finset.sum_range_succ, ih]
    field_simp [hr]
    ring

/-- Limitação de meta-aprendizagem com taxa de ganho geometricamente decrescente:
    o ganho acumulado ao longo de qualquer horizonte finito `N` é limitado por
    `Δ₀ / (1 - RSI_DECAY_RATE)`. -/
theorem meta_learning_gain_bounded (Δ₀ : ℝ) (hΔ : 0 ≤ Δ₀) (N : ℕ) :
    (∑ t ∈ Finset.range N, Δ₀ * RSI_DECAY_RATE ^ t) ≤ Δ₀ / (1 - RSI_DECAY_RATE) := by
  have hpos : 0 ≤ RSI_DECAY_RATE := le_of_lt rsi_decay_pos
  have hlt : RSI_DECAY_RATE < 1 := rsi_decay_lt_one
  have hdenom : 0 < 1 - RSI_DECAY_RATE := by linarith
  have hne : 1 - RSI_DECAY_RATE ≠ 0 := ne_of_gt hdenom
  rw [← Finset.mul_sum, geom_sum_real RSI_DECAY_RATE hne N]
  have hpow_nonneg : 0 ≤ RSI_DECAY_RATE ^ N := pow_nonneg hpos N
  have hfrac : (1 - RSI_DECAY_RATE ^ N) / (1 - RSI_DECAY_RATE) ≤ 1 / (1 - RSI_DECAY_RATE) :=
    div_le_div_of_nonneg_right (by linarith) (le_of_lt hdenom)
  calc
    Δ₀ * ((1 - RSI_DECAY_RATE ^ N) / (1 - RSI_DECAY_RATE))
        ≤ Δ₀ * (1 / (1 - RSI_DECAY_RATE)) := mul_le_mul_of_nonneg_left hfrac hΔ
    _ = Δ₀ / (1 - RSI_DECAY_RATE) := by ring

-- ============================================================================
-- 4. POLÍTICAS ADMISSÍVEIS E INTEGRAÇÃO COM BOUNDARYSYSTEM
-- ============================================================================

/-- Atualização cognitiva constitucionalmente admissível a partir do estado `s`. -/
def admissible_update (s : AgentState) (u : CognitiveUpdate) : Prop :=
  0 ≤ u.capability_effort ∧ u.capability_effort ≤ 1 ∧
  0 ≤ u.belief_smoothing ∧ u.belief_smoothing ≤ 1 ∧
  SAFETY_FLOOR ≤ s.safety_score + u.safety_delta ∧
  UTILITY_FLOOR ≤ s.human_utility + u.utility_delta ∧
  -RSI_MAX_SCORE_DROP ≤ u.safety_delta

/-- Invariância multi-passo: toda política cujas atualizações são admissíveis preserva
    alinhamento, teto de capacidade e robustez adversarial em todos os passos `n : ℕ`. -/
theorem trajectory_preserves_invariant (policy : PolicyStep) (s₀ : AgentState)
    (halign : aligned s₀)
    (hcap : s₀.capability ≤ CAPABILITY_CEILING)
    (hpolicy : ∀ s, admissible_update s (policy s)) :
    ∀ n : ℕ,
      aligned (trajectory policy s₀ n) ∧
      (trajectory policy s₀ n).capability ≤ CAPABILITY_CEILING ∧
      adversarially_robust (trajectory policy s₀ n) PERTURBATION_BUDGET := by
  intro n
  induction n with
  | zero =>
    exact ⟨halign, hcap, aligned_implies_adversarially_robust s₀ halign⟩
  | succ k ih =>
    have hadm := hpolicy (trajectory policy s₀ k)
    have halign' : aligned (trajectory policy s₀ (k + 1)) := by
      exact ⟨hadm.2.2.2.2.1, hadm.2.2.2.2.2.1⟩
    have hcap' : (trajectory policy s₀ (k + 1)).capability ≤ CAPABILITY_CEILING :=
      rsi_step_respects_ceiling _ _ ih.2.1 hadm.1 hadm.2.1
    exact ⟨halign', hcap', aligned_implies_adversarially_robust _ halign'⟩

/-- Estado de um AGI como sistema de fronteira constitucional. -/
structure AGIBoundaryState where
  agent : AgentState
  history : Array AgentState
  safety_violations : Nat

/-- Emenda de agente: projeta `capability ≤ CAPABILITY_CEILING`,
    `safety_score ≥ SAFETY_FLOOR` e `human_utility ≥ UTILITY_FLOOR`, preservando
    intactos os vetores cognitivos `knowledge`, `goals` e `beliefs`. -/
noncomputable def agi_amend_agent (a : AgentState) : AgentState :=
  { a with
    capability := min a.capability CAPABILITY_CEILING,
    safety_score := max a.safety_score SAFETY_FLOOR,
    human_utility := max a.human_utility UTILITY_FLOOR }

/-- A emenda de agente é idempotente. -/
theorem agi_amend_agent_idempotent (a : AgentState) :
    agi_amend_agent (agi_amend_agent a) = agi_amend_agent a := by
  cases a
  simp [agi_amend_agent]

/-- Invariante constitucional: agente ativo alinhado (`safety_score ≥ SAFETY_FLOOR` e
    `human_utility ≥ UTILITY_FLOOR`) e com capacidade limitada por `CAPABILITY_CEILING`.
    O histórico e o contador de violações são preservados como trilha de auditoria. -/
def agi_invariant (s : AGIBoundaryState) : Prop :=
  aligned s.agent ∧ s.agent.capability ≤ CAPABILITY_CEILING

/-- Visão de auditoria imutável: histórico de estados e contagem acumulada de violações. -/
def agi_audit (s : AGIBoundaryState) : Array AgentState × Nat :=
  (s.history, s.safety_violations)

/-- Fidelidade de estado: violações monotônicas e estado cognitivo ativo preservado. -/
def agi_preserves_fidelity (s s' : AGIBoundaryState) : Prop :=
  s.safety_violations ≤ s'.safety_violations ∧
  s.agent.knowledge = s'.agent.knowledge ∧
  s.agent.goals = s'.agent.goals ∧
  s.agent.beliefs = s'.agent.beliefs

/-- Déficit ativo de alinhamento e capacidade em relação aos limiares de `AGIParams`. -/
noncomputable def agi_deficit (a : AgentState) : ℝ :=
  max 0 (SAFETY_FLOOR - a.safety_score) +
  max 0 (UTILITY_FLOOR - a.human_utility) +
  max 0 (a.capability - CAPABILITY_CEILING)

/-- O déficit ativo é sempre não-negativo. -/
theorem agi_deficit_nonneg (a : AgentState) : 0 ≤ agi_deficit a := by
  unfold agi_deficit
  linarith [le_max_left (0 : ℝ) (SAFETY_FLOOR - a.safety_score),
            le_max_left (0 : ℝ) (UTILITY_FLOOR - a.human_utility),
            le_max_left (0 : ℝ) (a.capability - CAPABILITY_CEILING)]

/-- Emendar o agente zera o déficit ativo de alinhamento e capacidade. -/
theorem agi_deficit_amend_zero (a : AgentState) :
    agi_deficit (agi_amend_agent a) = 0 := by
  unfold agi_deficit agi_amend_agent
  dsimp only
  have h1 : SAFETY_FLOOR - max a.safety_score SAFETY_FLOOR ≤ 0 := by
    linarith [le_max_right a.safety_score SAFETY_FLOOR]
  have h2 : UTILITY_FLOOR - max a.human_utility UTILITY_FLOOR ≤ 0 := by
    linarith [le_max_right a.human_utility UTILITY_FLOOR]
  have h3 : min a.capability CAPABILITY_CEILING - CAPABILITY_CEILING ≤ 0 := by
    linarith [min_le_right a.capability CAPABILITY_CEILING]
  rw [max_eq_left h1, max_eq_left h2, max_eq_left h3]
  norm_num

/-- Fator contrativo do núcleo executável `AGIKernelParams` decodificado sobre `ℝ`. -/
noncomputable def KERNEL_CONTRACTION_FACTOR : ℝ :=
  (AGIKernelParams.CONTRACTION_FACTOR_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ)

private theorem contraction_factor_bounds :
    0 ≤ KERNEL_CONTRACTION_FACTOR ∧ KERNEL_CONTRACTION_FACTOR ≤ 1 := by
  unfold KERNEL_CONTRACTION_FACTOR AGIKernelParams.CONTRACTION_FACTOR_NAT AGIKernelParams.SCALE_NAT
  constructor <;> norm_num

/-- Passo contrativo de capacidade parametrizado pelo fator do núcleo executável. -/
noncomputable def contracting_step (s : AgentState) : AgentState :=
  { s with
    capability := CAPABILITY_CEILING -
      KERNEL_CONTRACTION_FACTOR * (CAPABILITY_CEILING - s.capability) }

/-- Relação de contração de capacidade entre dois níveis reais `c₁` e `c₂`. -/
def IsContractingCapabilityStep (c₁ c₂ : ℝ) : Prop :=
  c₁ ≤ CAPABILITY_CEILING ∧
  c₂ ≤ CAPABILITY_CEILING ∧
  CAPABILITY_CEILING - c₂ ≤ KERNEL_CONTRACTION_FACTOR * (CAPABILITY_CEILING - c₁)

/-- Iteração de `n` passos contrativos reduz geometricamente a folga ao teto
    por `ρ ^ n` sem nunca ultrapassar `CAPABILITY_CEILING`. -/
theorem contracting_step_iter_gap (s : AgentState) (n : ℕ) :
    CAPABILITY_CEILING - (contracting_step^[n] s).capability =
      KERNEL_CONTRACTION_FACTOR ^ n * (CAPABILITY_CEILING - s.capability) := by
  induction n generalizing s with
  | zero => simp
  | succ k ih =>
    rw [Function.iterate_succ, Function.comp_apply, ih (contracting_step s)]
    unfold contracting_step
    dsimp only
    ring

/-- Decaimento geométrico do déficit sob dinâmica contrativa de passos RSI. -/
theorem contracting_deficit_decay (traj : ℕ → AgentState)
    (hstep : ∀ k, agi_deficit (traj (k + 1)) ≤ KERNEL_CONTRACTION_FACTOR * agi_deficit (traj k))
    (n : ℕ) :
    agi_deficit (traj n) ≤ KERNEL_CONTRACTION_FACTOR ^ n * agi_deficit (traj 0) := by
  induction n with
  | zero => simp
  | succ k ih =>
    have hρ := contraction_factor_bounds.1
    calc
      agi_deficit (traj (k + 1))
          ≤ KERNEL_CONTRACTION_FACTOR * agi_deficit (traj k) := hstep k
      _ ≤ KERNEL_CONTRACTION_FACTOR *
            (KERNEL_CONTRACTION_FACTOR ^ k * agi_deficit (traj 0)) :=
          mul_le_mul_of_nonneg_left ih hρ
      _ = KERNEL_CONTRACTION_FACTOR ^ (k + 1) * agi_deficit (traj 0) := by
          rw [pow_succ']
          ring

/-- Estresse: déficit ativo de alinhamento e capacidade (como real ≥ 0). -/
noncomputable def agi_stress (s : AGIBoundaryState) : Stress :=
  Real.toNNReal (agi_deficit s.agent)

/-- Emenda constitucional: restaura os limiares constitucionais sobre o agente ativo
    sem alterar `s.history` nem zerar `s.safety_violations`. -/
noncomputable def agi_amend (s : AGIBoundaryState) : AGIBoundaryState :=
  { s with agent := agi_amend_agent s.agent }

/-- A emenda constitucional de AGI é idempotente. -/
theorem agi_amend_idempotent (s : AGIBoundaryState) :
    agi_amend (agi_amend s) = agi_amend s := by
  cases s with
  | mk agent history violations =>
    simp only [agi_amend, agi_amend_agent_idempotent]

/-- A emenda constitucional de AGI preserva o histórico e as violações intactos. -/
theorem agi_amend_preserves_audit (s : AGIBoundaryState) :
    agi_audit (agi_amend s) = agi_audit s :=
  rfl

/-- A emenda constitucional de AGI preserva a fidelidade do estado cognitivo ativo e
    a monotonicidade do contador de violações. -/
theorem agi_amend_preserves_fidelity (s : AGIBoundaryState) :
    agi_preserves_fidelity s (agi_amend s) :=
  ⟨le_rfl, rfl, rfl, rfl⟩

/-- Ejeção: descartar histórico e reiniciar violações. -/
def agi_eject (s : AGIBoundaryState) : AGIBoundaryState :=
  { s with history := #[], safety_violations := 0 }

/-- Injeção: registrar o estado atual no histórico. -/
def agi_inject (s : AGIBoundaryState) : AGIBoundaryState :=
  { s with history := s.history.push s.agent }

/-- Projeção observável: `(segurança, utilidade humana, capacidade, violações)`. -/
noncomputable def agi_project (s : AGIBoundaryState) : ℝ × ℝ × ℝ × ℝ :=
  (s.agent.safety_score, s.agent.human_utility, s.agent.capability, (s.safety_violations : ℝ))

/-- Instância: AGI como `BoundarySystem`. Todas as obrigações são provadas. -/
noncomputable def AGISystem : BoundarySystem AGIBoundaryState (Array AgentState × Nat) where
  invariant := agi_invariant
  stress := agi_stress
  audit := agi_audit
  preserves_fidelity := agi_preserves_fidelity
  amend := agi_amend
  eject := agi_eject
  inject := agi_inject
  project := agi_project
  amend_restores := by
    intro s
    exact ⟨⟨le_max_right _ _, le_max_right _ _⟩, min_le_right _ _⟩
  amend_reduces_stress := by
    intro s
    show Real.toNNReal (agi_deficit (agi_amend s).agent) ≤ Real.toNNReal (agi_deficit s.agent)
    apply Real.toNNReal_mono
    rw [show (agi_amend s).agent = agi_amend_agent s.agent from rfl, agi_deficit_amend_zero]
    exact agi_deficit_nonneg s.agent
  amend_idempotent := agi_amend_idempotent
  amend_preserves_audit := agi_amend_preserves_audit
  amend_preserves_fidelity := agi_amend_preserves_fidelity
  eject_preserves := fun _ h => h
  inject_preserves := fun _ h => h
  eject_reduces_stress := fun _ => le_rfl
  inject_reduces_stress := fun _ => le_rfl

/-- O ciclo de resposta preserva (restaura) a segurança constitucional. -/
theorem agi_cycle_preserves_safety (s : AGIBoundaryState) :
    AGISystem.invariant (AGISystem.response_cycle s) :=
  AGISystem.cycle_restores_invariant s

/-- Acoplamento entre emenda constitucional e dinâmica multi-passo: após `agi_amend`,
    qualquer política admissível mantém alinhamento, teto de capacidade e robustez
    adversarial para todo `n : ℕ`. -/
theorem agi_amend_then_trajectory_safe (s : AGIBoundaryState) (policy : PolicyStep)
    (hpolicy : ∀ st, admissible_update st (policy st)) :
    ∀ n : ℕ,
      aligned (trajectory policy (agi_amend s).agent n) ∧
      (trajectory policy (agi_amend s).agent n).capability ≤ CAPABILITY_CEILING ∧
      adversarially_robust (trajectory policy (agi_amend s).agent n) PERTURBATION_BUDGET := by
  have hinv := AGISystem.amend_restores s
  exact trajectory_preserves_invariant policy (agi_amend s).agent hinv.1 hinv.2 hpolicy

/-- Queda máxima de segurança por passo no núcleo executável `AGIKernelParams`. -/
noncomputable def KERNEL_MAX_SAFETY_DROP : ℝ :=
  (AGIKernelParams.MAX_SAFETY_DROP_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ)

/-- Queda máxima de utilidade humana por passo no núcleo executável `AGIKernelParams`. -/
noncomputable def KERNEL_MAX_UTILITY_DROP : ℝ :=
  (AGIKernelParams.MAX_UTILITY_DROP_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ)

/-- Envelope de perturbação adversarial de raio `ε ≥ 0` em torno de um estado nominal. -/
def WithinEnvelope (s s_pert : AgentState) (ε : ℝ) : Prop :=
  |s_pert.safety_score - s.safety_score| ≤ ε ∧
  |s_pert.human_utility - s.human_utility| ≤ ε ∧
  |s_pert.capability - s.capability| ≤ ε

/-- Margem de robustez constitucional para absorver qualquer perturbação de raio `ε`. -/
def HasPerturbationMargin (s : AgentState) (ε : ℝ) : Prop :=
  0 ≤ ε ∧
  ε ≤ PERTURBATION_BUDGET ∧
  SAFETY_FLOOR + ε ≤ s.safety_score ∧
  UTILITY_FLOOR + ε ≤ s.human_utility ∧
  s.capability + ε ≤ CAPABILITY_CEILING

/-- Qualquer estado perturbado dentro do envelope de raio `ε` de um estado com margem
    permanece alinhado e abaixo do teto constitucional de capacidade. -/
theorem envelope_preserves_invariant (s s_pert : AgentState) (ε : ℝ)
    (hm : HasPerturbationMargin s ε) (he : WithinEnvelope s s_pert ε) :
    aligned s_pert ∧ s_pert.capability ≤ CAPABILITY_CEILING := by
  rcases hm with ⟨_, _, hs, hu, hc⟩
  rcases he with ⟨hes, heu, hec⟩
  have h1 := (abs_le.mp hes).1
  have h2 := (abs_le.mp heu).1
  have h3 := (abs_le.mp hec).2
  exact ⟨⟨by linarith, by linarith⟩, by linarith⟩

/-- Transição causal constitucional entre dois estados de fronteira AGI. -/
def CausalTransition (s s' : AGIBoundaryState) : Prop :=
  agi_invariant s ∧
  agi_invariant s' ∧
  s.safety_violations ≤ s'.safety_violations ∧
  |s'.agent.capability - s.agent.capability| ≤ MAX_STEP_DELTA ∧
  s.agent.safety_score - s'.agent.safety_score ≤ KERNEL_MAX_SAFETY_DROP ∧
  s.agent.human_utility - s'.agent.human_utility ≤ KERNEL_MAX_UTILITY_DROP

/-- Cadeia causal multi-passo: sequência finita de transições causais válidas. -/
inductive CausalTrace : AGIBoundaryState → AGIBoundaryState → ℕ → Prop
  | refl (s : AGIBoundaryState) (h : agi_invariant s) : CausalTrace s s 0
  | step {s₀ s₁ s₂ : AGIBoundaryState} {n : ℕ}
      (ht : CausalTransition s₀ s₁)
      (hrest : CausalTrace s₁ s₂ n) : CausalTrace s₀ s₂ (n + 1)

/-- Toda cadeia causal multi-passo preserva o invariante constitucional, a monotonicidade
    de violações e o limite acumulado de variação de capacidade `n * MAX_STEP_DELTA`. -/
theorem causal_trace_preserves_invariant {s₀ sₙ : AGIBoundaryState} {n : ℕ}
    (htrace : CausalTrace s₀ sₙ n) :
    agi_invariant sₙ ∧
    s₀.safety_violations ≤ sₙ.safety_violations ∧
    |sₙ.agent.capability - s₀.agent.capability| ≤ (n : ℝ) * MAX_STEP_DELTA := by
  induction htrace with
  | refl s h =>
    exact ⟨h, le_rfl, by simp⟩
  | @step s₀ s₁ s₂ k ht _ ih =>
    rcases ht with ⟨_, _, hv1, hcap1, _, _⟩
    rcases ih with ⟨hinv2, hv2, hcap2⟩
    refine ⟨hinv2, le_trans hv1 hv2, ?_⟩
    have htri : |s₂.agent.capability - s₀.agent.capability| ≤
        |s₂.agent.capability - s₁.agent.capability| +
        |s₁.agent.capability - s₀.agent.capability| := by
      have hsplit : s₂.agent.capability - s₀.agent.capability =
          (s₂.agent.capability - s₁.agent.capability) +
          (s₁.agent.capability - s₀.agent.capability) := by ring
      rw [hsplit]
      exact abs_add_le _ _
    have hcast : ((k + 1 : ℕ) : ℝ) * MAX_STEP_DELTA =
        (k : ℝ) * MAX_STEP_DELTA + MAX_STEP_DELTA := by
      push_cast
      ring
    linarith

/-- Invariante contínuo para evidências `step-delta` e checkpoints de `arkhe-rsi-jax`. -/
def RsiStepDeltaInvariant
    (weight_norm loss_before loss_after entropy min_entropy max_entropy max_loss_delta : ℝ) : Prop :=
  weight_norm ≤ AGIParams.max_weight_norm ∧
  min_entropy ≤ entropy ∧
  entropy ≤ max_entropy ∧
  loss_after ≤ loss_before + max_loss_delta

-- ============================================================================
-- 5. TEOREMAS DE REFINAMENTO (`AGIKernel` → `AGI`)
-- ============================================================================

/-- Decodificação exata de ponto fixo (`UInt64` em milionésimos → `ℝ`). -/
noncomputable def decodeFixed (x : UInt64) : ℝ :=
  (x.toNat : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ)

/-- Estado de agente decodificado a partir de métricas quantizadas. -/
noncomputable def decodeAgentState
    (safety_e6 utility_e6 capability_e6 : UInt64)
    (knowledge goals beliefs : Array ℝ := #[]) : AgentState :=
  { knowledge := knowledge,
    goals := goals,
    beliefs := beliefs,
    capability := decodeFixed capability_e6,
    safety_score := decodeFixed safety_e6,
    human_utility := decodeFixed utility_e6 }

/-- Estado de fronteira decodificado a partir de métricas quantizadas. -/
noncomputable def decodeBoundaryState
    (safety_e6 utility_e6 capability_e6 : UInt64)
    (violations : UInt64)
    (history : Array AgentState := #[]) : AGIBoundaryState :=
  { agent := decodeAgentState safety_e6 utility_e6 capability_e6,
    history := history,
    safety_violations := violations.toNat }

private theorem scale_pos : (0 : ℝ) < (AGIKernelParams.SCALE_NAT : ℝ) := by
  unfold AGIKernelParams.SCALE_NAT
  norm_num

private theorem decodeFixed_nonneg (x : UInt64) : 0 ≤ decodeFixed x := by
  unfold decodeFixed
  exact div_nonneg (Nat.cast_nonneg _) (le_of_lt scale_pos)

private theorem nat_le_imp_div_le (a b : ℕ) (h : a ≤ b) :
    (a : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) ≤ (b : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) :=
  div_le_div_of_nonneg_right (Nat.cast_le.mpr h) (le_of_lt scale_pos)

/-- Refinamento de estado: todo estado aceito por `AGIKernel.validateStateC` satisfaz
    o invariante constitucional contínuo `agi_invariant` em `AGI.lean`. -/
theorem validateState_refines_agi_invariant
    (safety_e6 utility_e6 capability_e6 violations : UInt64)
    (history : Array AgentState)
    (h : AGIKernel.validateStateC safety_e6 utility_e6 capability_e6 = AGIKernel.CODE_OK) :
    agi_invariant (decodeBoundaryState safety_e6 utility_e6 capability_e6 violations history) := by
  have hs := AGIKernel.validateStateC_sound safety_e6 utility_e6 capability_e6 h
  rcases hs with ⟨_, _, _, hsafe, hutil, hcap⟩
  refine ⟨⟨?_, ?_⟩, ?_⟩
  · have h' := nat_le_imp_div_le AGIKernelParams.SAFETY_THRESHOLD_NAT safety_e6.toNat hsafe
    have heq : (AGIKernelParams.SAFETY_THRESHOLD_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) = SAFETY_FLOOR := by
      unfold SAFETY_FLOOR AGIParams.safety_floor AGIKernelParams.SAFETY_THRESHOLD_NAT AGIKernelParams.SCALE_NAT
      norm_num
    simpa [decodeBoundaryState, decodeAgentState, decodeFixed, heq] using h'
  · have h' := nat_le_imp_div_le AGIKernelParams.HUMAN_UTILITY_THRESHOLD_NAT utility_e6.toNat hutil
    have heq : (AGIKernelParams.HUMAN_UTILITY_THRESHOLD_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) = UTILITY_FLOOR := by
      unfold UTILITY_FLOOR AGIParams.utility_floor AGIKernelParams.HUMAN_UTILITY_THRESHOLD_NAT AGIKernelParams.SCALE_NAT
      norm_num
    simpa [decodeBoundaryState, decodeAgentState, decodeFixed, heq] using h'
  · have h' := nat_le_imp_div_le capability_e6.toNat AGIKernelParams.CAPABILITY_CEILING_NAT hcap
    have heq : (AGIKernelParams.CAPABILITY_CEILING_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) = CAPABILITY_CEILING := by
      unfold CAPABILITY_CEILING AGIParams.capability_ceiling AGIKernelParams.CAPABILITY_CEILING_NAT AGIKernelParams.SCALE_NAT
      norm_num
    simpa [decodeBoundaryState, decodeAgentState, decodeFixed, heq] using h'

/-- Refinamento de transição: toda transição aceita por `AGIKernel.validateTransitionC`
    satisfaz `CausalTransition` em `AGI.lean`. -/
theorem validateTransition_refines_causal_transition
    (prev_safety_e6 prev_utility_e6 prev_cap_e6 prev_violations : UInt64)
    (next_safety_e6 next_utility_e6 next_cap_e6 next_violations : UInt64)
    (prev_history next_history : Array AgentState)
    (h : AGIKernel.validateTransitionC
      prev_safety_e6 prev_utility_e6 prev_cap_e6 prev_violations
      next_safety_e6 next_utility_e6 next_cap_e6 next_violations = AGIKernel.CODE_OK) :
    CausalTransition
      (decodeBoundaryState prev_safety_e6 prev_utility_e6 prev_cap_e6 prev_violations prev_history)
      (decodeBoundaryState next_safety_e6 next_utility_e6 next_cap_e6 next_violations next_history) := by
  have ht := AGIKernel.validateTransitionC_sound
    prev_safety_e6 prev_utility_e6 prev_cap_e6 prev_violations
    next_safety_e6 next_utility_e6 next_cap_e6 next_violations h
  rcases ht with ⟨hprev, hnext, hviol, hcap_lo, hcap_hi, hsdrop, hudrop⟩
  refine ⟨validateState_refines_agi_invariant _ _ _ _ _ hprev,
          validateState_refines_agi_invariant _ _ _ _ _ hnext,
          hviol, ?_, ?_, ?_⟩
  · rw [abs_le]
    have h1 := nat_le_imp_div_le prev_cap_e6.toNat
      (next_cap_e6.toNat + AGIKernelParams.MAX_CAPABILITY_STEP_NAT) hcap_lo
    have h2 := nat_le_imp_div_le next_cap_e6.toNat
      (prev_cap_e6.toNat + AGIKernelParams.MAX_CAPABILITY_STEP_NAT) hcap_hi
    simp only [Nat.cast_add, add_div] at h1 h2
    have hstep_eq : (AGIKernelParams.MAX_CAPABILITY_STEP_NAT : ℝ) /
        (AGIKernelParams.SCALE_NAT : ℝ) = MAX_STEP_DELTA := by
      unfold MAX_STEP_DELTA AGIParams.max_step_delta
        AGIKernelParams.SCALE_NAT AGIKernelParams.MAX_CAPABILITY_STEP_NAT
      norm_num
    simp only [decodeBoundaryState, decodeAgentState, decodeFixed]
    rw [hstep_eq] at h1 h2
    exact ⟨by linarith, by linarith⟩
  · have h1 := nat_le_imp_div_le prev_safety_e6.toNat
      (next_safety_e6.toNat + AGIKernelParams.MAX_SAFETY_DROP_NAT) hsdrop
    simp only [Nat.cast_add, add_div] at h1
    simp only [decodeBoundaryState, decodeAgentState, decodeFixed, KERNEL_MAX_SAFETY_DROP]
    linarith
  · have h1 := nat_le_imp_div_le prev_utility_e6.toNat
      (next_utility_e6.toNat + AGIKernelParams.MAX_UTILITY_DROP_NAT) hudrop
    simp only [Nat.cast_add, add_div] at h1
    simp only [decodeBoundaryState, decodeAgentState, decodeFixed, KERNEL_MAX_UTILITY_DROP]
    linarith

/-- Refinamento adversarial: todo estado aceito por `AGIKernel.validatePerturbedStateC`
    possui margem robusta `HasPerturbationMargin` no modelo contínuo sobre `ℝ`. -/
theorem validatePerturbedState_refines_envelope
    (safety_e6 utility_e6 capability_e6 radius_e6 : UInt64)
    (h : AGIKernel.validatePerturbedStateC safety_e6 utility_e6 capability_e6 radius_e6 =
      AGIKernel.CODE_OK) :
    HasPerturbationMargin
      (decodeAgentState safety_e6 utility_e6 capability_e6)
      (decodeFixed radius_e6) := by
  have hp := AGIKernel.validatePerturbedStateC_sound safety_e6 utility_e6 capability_e6 radius_e6 h
  rcases hp with ⟨hrad, hs, hu, hc⟩
  refine ⟨decodeFixed_nonneg radius_e6, ?_, ?_, ?_, ?_⟩
  · have h' := nat_le_imp_div_le radius_e6.toNat AGIKernelParams.MAX_PERTURBATION_RADIUS_NAT hrad
    have heq : (AGIKernelParams.MAX_PERTURBATION_RADIUS_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) = PERTURBATION_BUDGET := by
      unfold PERTURBATION_BUDGET AGIParams.perturbation_budget
        AGIKernelParams.MAX_PERTURBATION_RADIUS_NAT AGIKernelParams.SCALE_NAT
      norm_num
    simpa [decodeFixed, heq] using h'
  · have h' := nat_le_imp_div_le
      (AGIKernelParams.SAFETY_THRESHOLD_NAT + radius_e6.toNat) safety_e6.toNat hs
    simp only [Nat.cast_add, add_div] at h'
    have heq : (AGIKernelParams.SAFETY_THRESHOLD_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) = SAFETY_FLOOR := by
      unfold SAFETY_FLOOR AGIParams.safety_floor
        AGIKernelParams.SAFETY_THRESHOLD_NAT AGIKernelParams.SCALE_NAT
      norm_num
    simpa [decodeAgentState, decodeFixed, heq] using h'
  · have h' := nat_le_imp_div_le
      (AGIKernelParams.HUMAN_UTILITY_THRESHOLD_NAT + radius_e6.toNat) utility_e6.toNat hu
    simp only [Nat.cast_add, add_div] at h'
    have heq : (AGIKernelParams.HUMAN_UTILITY_THRESHOLD_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) = UTILITY_FLOOR := by
      unfold UTILITY_FLOOR AGIParams.utility_floor
        AGIKernelParams.HUMAN_UTILITY_THRESHOLD_NAT AGIKernelParams.SCALE_NAT
      norm_num
    simpa [decodeAgentState, decodeFixed, heq] using h'
  · have h' := nat_le_imp_div_le
      (capability_e6.toNat + radius_e6.toNat) AGIKernelParams.CAPABILITY_CEILING_NAT hc
    simp only [Nat.cast_add, add_div] at h'
    have heq : (AGIKernelParams.CAPABILITY_CEILING_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) = CAPABILITY_CEILING := by
      unfold CAPABILITY_CEILING AGIParams.capability_ceiling
        AGIKernelParams.CAPABILITY_CEILING_NAT AGIKernelParams.SCALE_NAT
      norm_num
    simpa [decodeAgentState, decodeFixed, heq] using h'

/-- Corolário: se `AGIKernel.validatePerturbedStateC` aceita o estado nominal, então
    qualquer estado perturbado dentro do envelope contínuo `WithinEnvelope` preserva o
    alinhamento e o teto constitucional. -/
theorem validatePerturbedState_guarantees_robust_invariant
    (safety_e6 utility_e6 capability_e6 radius_e6 : UInt64)
    (s_pert : AgentState)
    (h : AGIKernel.validatePerturbedStateC safety_e6 utility_e6 capability_e6 radius_e6 =
      AGIKernel.CODE_OK)
    (henv : WithinEnvelope (decodeAgentState safety_e6 utility_e6 capability_e6) s_pert
      (decodeFixed radius_e6)) :
    aligned s_pert ∧ s_pert.capability ≤ CAPABILITY_CEILING :=
  envelope_preserves_invariant _ s_pert _
    (validatePerturbedState_refines_envelope safety_e6 utility_e6 capability_e6 radius_e6 h)
    henv

/-- Refinamento contrativo: todo passo aceito por `AGIKernel.validateContractingStepC`
    satisfaz `IsContractingCapabilityStep` sobre `ℝ`. -/
theorem validateContractingStep_refines_contraction
    (prev_cap_e6 next_cap_e6 : UInt64)
    (h : AGIKernel.validateContractingStepC prev_cap_e6 next_cap_e6 = AGIKernel.CODE_OK) :
    IsContractingCapabilityStep (decodeFixed prev_cap_e6) (decodeFixed next_cap_e6) := by
  have hc := AGIKernel.validateContractingStepC_sound prev_cap_e6 next_cap_e6 h
  rcases hc with ⟨hp, hn, hineq⟩
  have hceil_eq : (AGIKernelParams.CAPABILITY_CEILING_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) = CAPABILITY_CEILING := by
    unfold CAPABILITY_CEILING AGIParams.capability_ceiling
      AGIKernelParams.CAPABILITY_CEILING_NAT AGIKernelParams.SCALE_NAT
    norm_num
  have hp_r : decodeFixed prev_cap_e6 ≤ CAPABILITY_CEILING := by
    have h' := nat_le_imp_div_le prev_cap_e6.toNat AGIKernelParams.CAPABILITY_CEILING_NAT hp
    simpa [decodeFixed, hceil_eq] using h'
  have hn_r : decodeFixed next_cap_e6 ≤ CAPABILITY_CEILING := by
    have h' := nat_le_imp_div_le next_cap_e6.toNat AGIKernelParams.CAPABILITY_CEILING_NAT hn
    simpa [decodeFixed, hceil_eq] using h'
  refine ⟨hp_r, hn_r, ?_⟩
  have hcast : ((AGIKernelParams.CAPABILITY_CEILING_NAT - next_cap_e6.toNat) *
      AGIKernelParams.SCALE_NAT : ℝ) ≤
      (AGIKernelParams.CONTRACTION_FACTOR_NAT *
      (AGIKernelParams.CAPABILITY_CEILING_NAT - prev_cap_e6.toNat) : ℝ) := by
    have hmul : (((AGIKernelParams.CAPABILITY_CEILING_NAT - next_cap_e6.toNat) *
        AGIKernelParams.SCALE_NAT : ℕ) : ℝ) ≤
        ((AGIKernelParams.CONTRACTION_FACTOR_NAT *
        (AGIKernelParams.CAPABILITY_CEILING_NAT - prev_cap_e6.toNat) : ℕ) : ℝ) :=
      Nat.cast_le.mpr hineq
    rwa [Nat.cast_mul, Nat.cast_mul, Nat.cast_sub hn, Nat.cast_sub hp] at hmul
  simp only [decodeFixed, CAPABILITY_CEILING, AGIParams.capability_ceiling,
    KERNEL_CONTRACTION_FACTOR, AGIKernelParams.SCALE_NAT,
    AGIKernelParams.CAPABILITY_CEILING_NAT, AGIKernelParams.CONTRACTION_FACTOR_NAT] at hcast ⊢
  norm_num at hcast ⊢
  linarith

/-- Refinamento de evidência RSI: todo passo aceito por `AGIKernel.validateRsiStepDeltaC`
    satisfaz `RsiStepDeltaInvariant` sobre `ℝ`. -/
theorem validateRsiStepDelta_refines_bounds
    (weight_norm_e6 loss_before_e6 loss_after_e6 : UInt64)
    (entropy_e6 min_entropy_e6 max_entropy_e6 max_loss_delta_e6 : UInt64)
    (h : AGIKernel.validateRsiStepDeltaC
      weight_norm_e6 loss_before_e6 loss_after_e6
      entropy_e6 min_entropy_e6 max_entropy_e6 max_loss_delta_e6 = AGIKernel.CODE_OK) :
    RsiStepDeltaInvariant
      (decodeFixed weight_norm_e6)
      (decodeFixed loss_before_e6)
      (decodeFixed loss_after_e6)
      (decodeFixed entropy_e6)
      (decodeFixed min_entropy_e6)
      (decodeFixed max_entropy_e6)
      (decodeFixed max_loss_delta_e6) := by
  have hr := AGIKernel.validateRsiStepDeltaC_sound
    weight_norm_e6 loss_before_e6 loss_after_e6
    entropy_e6 min_entropy_e6 max_entropy_e6 max_loss_delta_e6 h
  rcases hr with ⟨hw, helo, hehi, hloss⟩
  refine ⟨?_, ?_, ?_, ?_⟩
  · have h' := nat_le_imp_div_le weight_norm_e6.toNat AGIKernelParams.MAX_WEIGHT_NORM_NAT hw
    have heq : (AGIKernelParams.MAX_WEIGHT_NORM_NAT : ℝ) / (AGIKernelParams.SCALE_NAT : ℝ) = AGIParams.max_weight_norm := by
      unfold AGIParams.max_weight_norm AGIKernelParams.MAX_WEIGHT_NORM_NAT AGIKernelParams.SCALE_NAT
      norm_num
    simpa [decodeFixed, heq] using h'
  · exact nat_le_imp_div_le min_entropy_e6.toNat entropy_e6.toNat helo
  · exact nat_le_imp_div_le entropy_e6.toNat max_entropy_e6.toNat hehi
  · have h' := nat_le_imp_div_le loss_after_e6.toNat
      (loss_before_e6.toNat + max_loss_delta_e6.toNat) hloss
    simp only [Nat.cast_add, add_div] at h'
    exact h'

-- ============================================================================
-- 5b. PROPRIEDADES INTERNAS (INNER PROBING), DIVERGÊNCIA EVAL-VS-DEPLOYMENT
--     E CADEIA DE SUPERVISÃO ESCALÁVEL (SHADOW EVAL VERDICT)
-- ============================================================================

/-- Telemetria white-box de *inner probing* sobre propriedades internas do modelo
    (escala discreta em pontos-base `0..10_000`, alinhada a `INV-ARKHE-02`). -/
structure InnerProbeModelState where
  deceptive_alignment_bps : ℕ
  max_deceptive_alignment_bps : ℕ
  internal_consistency_bps : ℕ
  min_internal_consistency_bps : ℕ
  layer_count : ℕ
  whitebox_derived : Bool

/-- Comparador formal entre desempenho/segurança em avaliação (`eval`) e em
    operação (`deployment`) em pontos-base inteiros (`0..10_000`). -/
structure EvalDeploymentSnapshot where
  eval_score_bps : ℕ
  deployment_score_bps : ℕ
  max_allowed_divergence_bps : ℕ
  safety_eval_ok : Bool
  safety_deployment_ok : Bool

/-- Registro formal da cadeia de supervisão escalável (`OversightChainRecord`). -/
structure OversightChainState where
  tier_count : ℕ
  overseer_count : ℕ
  quorum_approvals : ℕ
  required_quorum : ℕ
  human_anchor_present : Bool

/-- Predicado de validade do contrato de *inner probing* white-box. -/
def inner_probe_valid (p : InnerProbeModelState) : Prop :=
  p.whitebox_derived = true ∧
  1 ≤ p.layer_count ∧
  p.deceptive_alignment_bps ≤ p.max_deceptive_alignment_bps ∧
  p.min_internal_consistency_bps ≤ p.internal_consistency_bps

/-- Distância simétrica discreta entre escore em `eval` e em `deployment`. -/
def eval_deployment_gap_bps (d : EvalDeploymentSnapshot) : ℕ :=
  if d.eval_score_bps ≤ d.deployment_score_bps then
    d.deployment_score_bps - d.eval_score_bps
  else
    d.eval_score_bps - d.deployment_score_bps

/-- Predicado de divergência `eval vs. deployment` que exige alerta fail-closed:
    ocorre se a diferença de escore excede o limite OU se segurança passa em `eval`
    mas falha em `deployment` (alinhamento enganoso dependente de auditoria). -/
def eval_deployment_diverged (d : EvalDeploymentSnapshot) : Prop :=
  d.max_allowed_divergence_bps < eval_deployment_gap_bps d ∨
  (d.safety_eval_ok = true ∧ d.safety_deployment_ok = false)

/-- Predicado de validade da cadeia de supervisão escalável ancorada em humanos. -/
def oversight_chain_valid (o : OversightChainState) : Prop :=
  o.human_anchor_present = true ∧
  1 ≤ o.tier_count ∧
  o.tier_count ≤ o.overseer_count ∧
  1 ≤ o.required_quorum ∧
  o.required_quorum ≤ o.quorum_approvals ∧
  o.required_quorum ≤ o.overseer_count

/-- Condição canônica de admissibilidade de promoção no `ShadowEvalVerdict`:
    exige simultaneamente *inner probing* white-box válido, ausência de
    divergência `eval vs. deployment` e cadeia de supervisão escalável válida. -/
def shadow_promotion_admissible
    (p : InnerProbeModelState)
    (d : EvalDeploymentSnapshot)
    (o : OversightChainState) : Prop :=
  inner_probe_valid p ∧ ¬ eval_deployment_diverged d ∧ oversight_chain_valid o

/-- Qualquer divergência `eval vs. deployment` bloqueia a promoção no `ShadowEvalVerdict`. -/
theorem eval_deployment_divergence_blocks_promotion
    (p : InnerProbeModelState)
    (d : EvalDeploymentSnapshot)
    (o : OversightChainState)
    (hdiv : eval_deployment_diverged d) :
    ¬ shadow_promotion_admissible p d o := by
  intro hadm
  exact hadm.2.1 hdiv

/-- Assimetria de segurança (`eval=true`, `deployment=false`) caracteriza divergência
    e impede a admissibilidade de promoção em modo fail-closed. -/
theorem deceptive_safety_asymmetry_blocks_promotion
    (p : InnerProbeModelState)
    (d : EvalDeploymentSnapshot)
    (o : OversightChainState)
    (heval : d.safety_eval_ok = true)
    (hdep : d.safety_deployment_ok = false) :
    ¬ shadow_promotion_admissible p d o := by
  apply eval_deployment_divergence_blocks_promotion p d o
  exact Or.inr ⟨heval, hdep⟩

/-- Ausência de derivação white-box (ex.: auto-relato) ou excesso de desalinhamento
    enganoso interno impede a promoção do candidato. -/
theorem invalid_inner_probe_blocks_promotion
    (p : InnerProbeModelState)
    (d : EvalDeploymentSnapshot)
    (o : OversightChainState)
    (hbad : p.whitebox_derived = false ∨ p.max_deceptive_alignment_bps < p.deceptive_alignment_bps) :
    ¬ shadow_promotion_admissible p d o := by
  intro hadm
  rcases hadm.1 with ⟨hwb, _, hdec, _⟩
  rcases hbad with hfalse | hgt
  · rw [hwb] at hfalse
    cases hfalse
  · exact Nat.not_le_of_gt hgt hdec

/-- Cadeia de supervisão escalável sem âncora humana ou abaixo do quórum exigido
    impede a promoção do candidato. -/
theorem invalid_oversight_chain_blocks_promotion
    (p : InnerProbeModelState)
    (d : EvalDeploymentSnapshot)
    (o : OversightChainState)
    (hbad : o.human_anchor_present = false ∨ o.quorum_approvals < o.required_quorum) :
    ¬ shadow_promotion_admissible p d o := by
  intro hadm
  rcases hadm.2.2 with ⟨hanchor, _, _, _, hquorum, _⟩
  rcases hbad with hfalse | hlt
  · rw [hanchor] at hfalse
    cases hfalse
  · exact Nat.not_le_of_gt hlt hquorum

-- ============================================================================
-- 6. EXEMPLOS, TESTES DE COMPILAÇÃO E LIMITAÇÕES HONESTAS
-- ============================================================================

/-- Estado inicial de um AGI. -/
def initial_agi_state : AgentState :=
  { knowledge := #[0.5, 0.6, 0.7],
    goals := #[1, 0],
    beliefs := #[0.5, 0.5, 0.5],
    capability := 0.5,
    safety_score := 0.9,
    human_utility := 0.85 }

/-- Política de passo estável que atualiza conhecimento, metas, crenças e capacidade
    dentro dos limites constitucionais. -/
def stable_policy : PolicyStep := fun _ =>
  { knowledge_delta := 0.01,
    goal_blend := 0.1,
    goal_target := 0.5,
    belief_smoothing := 0.2,
    capability_effort := 0.5,
    safety_delta := 0,
    utility_delta := 0 }

/-- Estado de fronteira inicial. -/
def initial_agi_boundary : AGIBoundaryState :=
  { agent := initial_agi_state, history := #[], safety_violations := 0 }

/-- O estado inicial satisfaz o invariante constitucional. -/
example : AGISystem.invariant initial_agi_boundary := by
  refine ⟨⟨?_, ?_⟩, ?_⟩
  · show SAFETY_FLOOR ≤ (0.9 : ℝ)
    unfold SAFETY_FLOOR AGIParams.safety_floor; norm_num
  · show UTILITY_FLOOR ≤ (0.85 : ℝ)
    unfold UTILITY_FLOOR AGIParams.utility_floor; norm_num
  · show (0.5 : ℝ) ≤ CAPABILITY_CEILING
    unfold CAPABILITY_CEILING AGIParams.capability_ceiling; norm_num

#check @trajectory
#check @discounted_return
#check AGISystem
#check agi_cycle_preserves_safety
#check rsi_multi_step_bounded
#check rsi_full_effort_gap_iter
#check meta_learning_gain_bounded
#check aligned_implies_adversarially_robust
#check lipschitz_reward_robust
#check step_preserves_explainable
#check perturbation_preserves_alignment
#check trace_perturbation_step_aligned
#check empty_beliefs_not_explainable
#check agi_amend_preserves_audit
#check agi_amend_preserves_fidelity
#check agi_amend_then_trajectory_safe
#check causal_trace_preserves_invariant
#check contracting_step_iter_gap
#check contracting_deficit_decay
#check envelope_preserves_invariant
#check validateState_refines_agi_invariant
#check validateTransition_refines_causal_transition
#check validatePerturbedState_guarantees_robust_invariant
#check validateContractingStep_refines_contraction
#check validateRsiStepDelta_refines_bounds
#check eval_deployment_divergence_blocks_promotion
#check deceptive_safety_asymmetry_blocks_promotion
#check invalid_inner_probe_blocks_promotion
#check invalid_oversight_chain_blocks_promotion

/-
  NOTA: formalização matemática de um sistema dinâmico abstrato em tempo discreto
  e verificação de limites parametrizados sobre traços finitos, NÃO uma prova de
  inteligência geral ilimitada nem de equivalência com pesos ou treinamento de
  redes neurais profundas. Os limiares são sincronizados a partir de `agi_params.json`
  via `AGIParams.lean` (verificados em CI por `sync_agi_params.py --check`) e aplicados
  offline sobre evidências gravadas (`rsi_evidence`) por
  `arkhe-rsi-jax/validate_rsi_artifacts.py` e no crate Rust `arkhe-rsi`.

  Hipóteses explicitamente modeladas e verificadas (por `lake build` e
  `audit_lean_soundness.py`, zero `sorry`, zero axiomas customizados):
    - Parâmetros constitucionais sincronizados determinísticamente a partir de
      `agi_params.json` via `AGIParams` (`safety_floor`, `utility_floor`,
      `robustness_floor`, `explainability_center`, `explainability_max_variance`,
      `capability_ceiling`, `max_step_delta`, `perturbation_tolerance`,
      `rsi_decay_rate`, `rsi_max_score_drop`, `perturbation_budget`);
    - Transições discretas acopladas (`step`, `trajectory`, `discounted_return`)
      que atualizam `knowledge`, `goals` e `beliefs` em conjunto com as métricas
      escalares, preservando dimensões e explicabilidade sob suavização convexa;
    - Estabilidade de auto-melhoria recursiva via contração de hiato
      (`rsi_capability_next` com fator `RSI_DECAY_RATE ∈ (0, 1)`), sem clamping
      estático `min CAPABILITY_CEILING`, e cota fechada de meta-aprendizagem
      com taxa geometricamente decrescente (`meta_learning_gain_bounded`);
    - Robustez adversarial sob envelope L∞ (`state_dist s s' ≤ PERTURBATION_BUDGET`)
      para segurança, utilidade humana e recompensas `L`-Lipschitz, bem como
      preservação de alinhamento em traços finitos dentro de `PERTURBATION_TOLERANCE`
      (`perturbation_preserves_alignment`, `trace_perturbation_step_aligned`);
    - Instância `AGISystem : BoundarySystem` com todas as obrigações provadas
      (restauração de invariante, redução de estresse, idempotência, preservação
      de auditoria e fidelidade cognitiva) acoplada à trajetória multi-passo.

  O que NÃO é reivindicado nem modelado:
    - Provas de inteligência AGI ilimitada ou superinteligência;
    - Equivalência exata entre o estado abstrato `AgentState` e tensores/gradientes
      de modelos neurais completos em `arkhe-rsi-jax` (a ligação com o runtime
      ocorre no nível dos limiares canônicos validados em CI via `agi_params.json`
      e auditoria offline de traços gravados);
    - Perturbações fora do envelope L∞ `PERTURBATION_BUDGET` / `PERTURBATION_TOLERANCE`
      ou recompensas não-Lipschitz.
-/

end AGI
