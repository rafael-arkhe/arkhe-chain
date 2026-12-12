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

end Boundary
