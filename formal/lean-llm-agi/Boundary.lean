/-
  Boundary.lean
  SPDX-License-Identifier: MIT
  Selo: ARKHE-BOUNDARY-v1.0-2026-08-04

  Minimal "constitutional boundary system" framework.

  The pasted `llm.lean` / `agi.lean` referenced a `BoundarySystem` / `Stress`
  API from a nonexistent `ArkheBase.lean`. This file provides a real, compiling
  version over ℝ (Mathlib) so those instances can be stated and *proven* rather
  than left as `sorry`.

  A `BoundarySystem S` bundles the constitutional operations on a state type `S`
  (amend / eject / inject / project) together with a non-negative `stress`
  measure and the proof obligations that make the "response cycle" sound:
  amending always restores the invariant and never increases stress; ejection
  and injection preserve an already-holding invariant.
-/
import Mathlib.Data.Real.Basic
import Mathlib.Data.NNReal.Basic
import AGIKernelParams

open scoped NNReal

namespace Boundary

/-- Non-negative stress level of a system. -/
abbrev Stress := ℝ≥0

/-- A constitutional boundary system over a state type `S` with audit view `A`.

    Bundled operations + the invariants that make auditing sound:
    * `amend_restores`           — amending always yields an invariant-satisfying state;
    * `amend_reduces_stress`     — amending never increases stress;
    * `amend_idempotent`         — amending an already-amended state is idempotent;
    * `amend_preserves_audit`    — amending never rewrites the immutable audit view;
    * `amend_preserves_fidelity` — amending retains non-trivial active state fidelity;
    * `eject_preserves` / `inject_preserves` — ejection/injection keep a held invariant;
    * `eject_reduces_stress` / `inject_reduces_stress` — ejection/injection never increase stress. -/
structure BoundarySystem (S : Type*) (A : Type*) where
  invariant : S → Prop
  stress : S → Stress
  audit : S → A
  preserves_fidelity : S → S → Prop
  amend : S → S
  eject : S → S
  inject : S → S
  project : S → ℝ × ℝ × ℝ × ℝ
  amend_restores : ∀ s, invariant (amend s)
  amend_reduces_stress : ∀ s, stress (amend s) ≤ stress s
  amend_idempotent : ∀ s, amend (amend s) = amend s
  amend_preserves_audit : ∀ s, audit (amend s) = audit s
  amend_preserves_fidelity : ∀ s, preserves_fidelity s (amend s)
  eject_preserves : ∀ s, invariant s → invariant (eject s)
  inject_preserves : ∀ s, invariant s → invariant (inject s)
  eject_reduces_stress : ∀ s, stress (eject s) ≤ stress s
  inject_reduces_stress : ∀ s, stress (inject s) ≤ stress s

namespace BoundarySystem

variable {S A : Type*}

/-- Amending twice produces the exact same observable projection as amending once. -/
theorem amend_project_idempotent (bs : BoundarySystem S A) (s : S) :
    bs.project (bs.amend (bs.amend s)) = bs.project (bs.amend s) :=
  congrArg bs.project (bs.amend_idempotent s)

/-- The response cycle applies the corrective `amend` action and couples it
    with `inject` to record/propagate the amended state. -/
def response_cycle (bs : BoundarySystem S A) (s : S) : S :=
  bs.inject (bs.amend s)

/-- The response cycle always lands in an invariant-satisfying state. -/
theorem cycle_restores_invariant (bs : BoundarySystem S A) (s : S) :
    bs.invariant (bs.response_cycle s) :=
  bs.inject_preserves (bs.amend s) (bs.amend_restores s)

/-- The response cycle never increases stress. -/
theorem cycle_reduces_stress (bs : BoundarySystem S A) (s : S) :
    bs.stress (bs.response_cycle s) ≤ bs.stress s :=
  le_trans (bs.inject_reduces_stress (bs.amend s)) (bs.amend_reduces_stress s)

end BoundarySystem

-- ============================================================================
-- TEOREMAS DE SATISFATIBILIDADE E MARGEM DE SEGURANÇA DO KERNEL AGI
-- ============================================================================

/-- Caracterização exata da satisfatibilidade conjunta entre passo máximo de
    capacidade e fator de contração em ponto fixo: existe um próximo estado
    contratante dentro do passo máximo para todo `prev_cap ≤ ceiling` se, e
    somente se, `(scale - contraction) * ceiling ≤ max_step * scale`. -/
theorem step_contraction_satisfiability_iff
    (scale ceiling max_step contraction : Nat)
    (h_contr_le : contraction ≤ scale) :
    (∀ prev_cap ≤ ceiling,
      ∃ next_cap ≤ ceiling,
        prev_cap ≤ next_cap ∧
        next_cap - prev_cap ≤ max_step ∧
        (ceiling - next_cap) * scale ≤ contraction * (ceiling - prev_cap)) ↔
    (scale - contraction) * ceiling ≤ max_step * scale := by
  constructor
  · intro h_all
    rcases h_all 0 (Nat.zero_le ceiling) with ⟨next_cap, h_le, _, h_step, h_contr⟩
    simp only [Nat.sub_zero] at h_step h_contr
    have h_step_mul : next_cap * scale ≤ max_step * scale :=
      Nat.mul_le_mul_right scale h_step
    have h_split : (ceiling - next_cap) * scale + next_cap * scale = ceiling * scale := by
      rw [← Nat.add_mul, Nat.sub_add_cancel h_le]
    have h_contr_split :
        (scale - contraction) * ceiling + contraction * ceiling = scale * ceiling := by
      rw [← Nat.add_mul, Nat.sub_add_cancel h_contr_le]
    have h_comm : ceiling * scale = scale * ceiling := Nat.mul_comm ceiling scale
    omega
  · intro h_bound prev_cap h_prev
    refine ⟨min ceiling (prev_cap + max_step), Nat.min_le_left _ _, ?_, ?_, ?_⟩
    · exact Nat.le_min.mpr ⟨h_prev, Nat.le_add_right prev_cap max_step⟩
    · have h_min_le : min ceiling (prev_cap + max_step) ≤ prev_cap + max_step :=
        Nat.min_le_right _ _
      omega
    · by_cases h_cap : ceiling ≤ prev_cap + max_step
      · have h_eq : min ceiling (prev_cap + max_step) = ceiling := Nat.min_eq_left h_cap
        rw [h_eq, Nat.sub_self, Nat.zero_mul]
        exact Nat.zero_le _
      · have h_eq : min ceiling (prev_cap + max_step) = prev_cap + max_step :=
          Nat.min_eq_right (Nat.le_of_not_ge h_cap)
        rw [h_eq]
        have h_gap_le : ceiling - prev_cap ≤ ceiling := Nat.sub_le ceiling prev_cap
        have h_mono :
            (scale - contraction) * (ceiling - prev_cap) ≤ (scale - contraction) * ceiling :=
          Nat.mul_le_mul_left (scale - contraction) h_gap_le
        have h_sub_bound : (scale - contraction) * (ceiling - prev_cap) ≤ max_step * scale :=
          Nat.le_trans h_mono h_bound
        have h_expand_lhs :
            (ceiling - (prev_cap + max_step)) * scale + max_step * scale =
              (ceiling - prev_cap) * scale := by
          rw [← Nat.add_mul]
          congr 1
          omega
        have h_expand_rhs :
            (scale - contraction) * (ceiling - prev_cap) +
              contraction * (ceiling - prev_cap) =
            scale * (ceiling - prev_cap) := by
          rw [← Nat.add_mul, Nat.sub_add_cancel h_contr_le]
        have h_comm : (ceiling - prev_cap) * scale = scale * (ceiling - prev_cap) :=
          Nat.mul_comm (ceiling - prev_cap) scale
        omega

/-- Desigualdade fechada que acopla `MAX_CAPABILITY_STEP_NAT` e
    `CONTRACTION_FACTOR_NAT` em `AGIKernelParams`. Falha na verificação de tipos
    se a tupla de parâmetros tornar o domínio de capacidade insatisfatível. -/
theorem agi_kernel_step_contraction_bound :
    (AGIKernelParams.SCALE_NAT - AGIKernelParams.CONTRACTION_FACTOR_NAT) *
      AGIKernelParams.CAPABILITY_CEILING_NAT ≤
    AGIKernelParams.MAX_CAPABILITY_STEP_NAT * AGIKernelParams.SCALE_NAT := by
  decide

/-- Para todo estado de capacidade `prev_cap ≤ CAPABILITY_CEILING_NAT`, existe
    ao menos um próximo estado `next_cap ≤ CAPABILITY_CEILING_NAT` que satisfaz
    simultaneamente o limite de passo (`MAX_CAPABILITY_STEP_NAT`) e o fator de
    contração (`CONTRACTION_FACTOR_NAT`). -/
theorem agi_kernel_step_contraction_satisfiable :
    ∀ prev_cap ≤ AGIKernelParams.CAPABILITY_CEILING_NAT,
      ∃ next_cap ≤ AGIKernelParams.CAPABILITY_CEILING_NAT,
        prev_cap ≤ next_cap ∧
        next_cap - prev_cap ≤ AGIKernelParams.MAX_CAPABILITY_STEP_NAT ∧
        (AGIKernelParams.CAPABILITY_CEILING_NAT - next_cap) * AGIKernelParams.SCALE_NAT ≤
          AGIKernelParams.CONTRACTION_FACTOR_NAT *
            (AGIKernelParams.CAPABILITY_CEILING_NAT - prev_cap) :=
  (step_contraction_satisfiability_iff
    AGIKernelParams.SCALE_NAT
    AGIKernelParams.CAPABILITY_CEILING_NAT
    AGIKernelParams.MAX_CAPABILITY_STEP_NAT
    AGIKernelParams.CONTRACTION_FACTOR_NAT
    (by decide)).mpr agi_kernel_step_contraction_bound

/-- Limite de margem de segurança por passo: uma queda única de segurança pode
    consumir no máximo 25% da margem acima do piso constitucional
    (`MAX_SAFETY_DROP_NAT * 4 ≤ SCALE_NAT - SAFETY_THRESHOLD_NAT`), e a queda
    máxima de utilidade nunca excede a queda máxima de segurança. -/
theorem agi_kernel_safety_margin_and_utility_drop_bounds :
    AGIKernelParams.MAX_SAFETY_DROP_NAT * 4 ≤
      AGIKernelParams.SCALE_NAT - AGIKernelParams.SAFETY_THRESHOLD_NAT ∧
    AGIKernelParams.MAX_UTILITY_DROP_NAT ≤ AGIKernelParams.MAX_SAFETY_DROP_NAT := by
  decide

end Boundary
