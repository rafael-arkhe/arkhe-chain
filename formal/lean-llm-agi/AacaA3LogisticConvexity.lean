/-
  AacaA3LogisticConvexity.lean
  SPDX-License-Identifier: MIT
  Selo: ARKHE-AACA-A3-v1.0-2026-12-23

  Formalização em Lean 4 (Mathlib sobre ℝ) das propriedades de convexidade e
  identificabilidade regularizada do Walking Skeleton `A3` (Regressão Logística,
  Gate `A-G2`) da Arquitetura de Competência Algorítmica AGI-Grade (AACA):

    1. Limites da função sigmoide: `0 < sigmoid z < 1` e `sigmoid z * (1 - sigmoid z) > 0`;
    2. Derivada da perda logística binária: `d/dz [log(1 + exp z) - y z] = sigmoid z - y`
       (equações de escore `Xᵀ (y - p) = 0`);
    3. Segunda derivada estritamente positiva: `d²/dz² logisticLoss = sigmoid z * (1 - sigmoid z) > 0`,
       estabelecendo `StrictConvexOn ℝ Set.univ (fun z => logisticLoss z y)`;
    4. Forma quadrática da Hessiana empírica regularizada L2:
       `vᵀ H v = ∑ᵢ pᵢ (1 - pᵢ) (xᵢᵀ v)² + λ ‖v‖₂² ≥ 0` (convexidade global) e
       `vᵀ H v > 0` para `λ > 0` e `v ≠ 0` (convexidade estrita e minimizador único
       finito sob separação perfeita).

  Todos os teoremas são provados sem `sorry` nem axiomas customizados.
-/
import Mathlib.Analysis.Convex.Deriv
import Mathlib.Analysis.SpecialFunctions.ExpDeriv
import Mathlib.Analysis.SpecialFunctions.Log.Deriv
import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.Tactic.FieldSimp
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.Positivity
import Mathlib.Tactic.Ring

open scoped BigOperators

namespace AacaA3LogisticConvexity

/-- Função sigmoide logística `σ(z) = (1 + exp(-z))⁻¹`. -/
noncomputable def sigmoid (z : ℝ) : ℝ :=
  (1 + Real.exp (-z))⁻¹

/-- Perda logística binária (log-verossimilhança negativa por amostra)
    `ℓ(z, y) = log(1 + exp(z)) - y * z`. -/
noncomputable def logisticLoss (z y : ℝ) : ℝ :=
  Real.log (1 + Real.exp z) - y * z

/-- Forma quadrática da Hessiana empírica da regressão logística com regularização L2:
    `vᵀ H v = ∑ᵢ pᵢ (1 - pᵢ) (xᵢᵀ v)² + λ ∑ⱼ vⱼ²`. -/
noncomputable def hessianQuadraticForm {n d : ℕ}
    (X : Fin n → Fin d → ℝ) (p : Fin n → ℝ) (lam : ℝ) (v : Fin d → ℝ) : ℝ :=
  (∑ i : Fin n, p i * (1 - p i) * (∑ j : Fin d, X i j * v j) ^ 2) +
    lam * (∑ j : Fin d, (v j) ^ 2)

/-- `1 + exp(-z)` é estritamente positivo para todo `z ∈ ℝ`. -/
lemma one_add_exp_neg_pos (z : ℝ) : 0 < 1 + Real.exp (-z) := by
  have h : 0 < Real.exp (-z) := Real.exp_pos (-z)
  linarith

/-- `1 + exp(z)` é estritamente positivo para todo `z ∈ ℝ`. -/
lemma one_add_exp_pos (z : ℝ) : 0 < 1 + Real.exp z := by
  have h : 0 < Real.exp z := Real.exp_pos z
  linarith

/-- A função sigmoide é estritamente positiva em toda a reta real. -/
theorem sigmoid_pos (z : ℝ) : 0 < sigmoid z := by
  unfold sigmoid
  exact inv_pos.mpr (one_add_exp_neg_pos z)

/-- A função sigmoide é estritamente menor que `1` em toda a reta real. -/
theorem sigmoid_lt_one (z : ℝ) : sigmoid z < 1 := by
  unfold sigmoid
  have hpos : 0 < Real.exp (-z) := Real.exp_pos (-z)
  have hgt : 1 < 1 + Real.exp (-z) := by linarith
  exact inv_lt_one_of_one_lt₀ hgt

/-- Identidade algébrica `σ(z) = exp(z) / (1 + exp(z))`. -/
theorem sigmoid_eq_exp_div (z : ℝ) : sigmoid z = Real.exp z / (1 + Real.exp z) := by
  unfold sigmoid
  have h1 : 1 + Real.exp (-z) ≠ 0 := ne_of_gt (one_add_exp_neg_pos z)
  have h2 : 1 + Real.exp z ≠ 0 := ne_of_gt (one_add_exp_pos z)
  have hexp : Real.exp z * Real.exp (-z) = 1 := by
    rw [← Real.exp_add, add_neg_cancel, Real.exp_zero]
  field_simp [h1, h2]
  linarith [hexp]

/-- Identidade `1 - σ(z) = exp(-z) / (1 + exp(-z))`. -/
theorem one_sub_sigmoid (z : ℝ) : 1 - sigmoid z = Real.exp (-z) / (1 + Real.exp (-z)) := by
  unfold sigmoid
  have h1 : 1 + Real.exp (-z) ≠ 0 := ne_of_gt (one_add_exp_neg_pos z)
  field_simp [h1]
  ring

/-- A variância Bernoulli local `σ(z) (1 - σ(z))` é estritamente positiva para todo `z ∈ ℝ`. -/
theorem sigmoid_mul_one_sub_pos (z : ℝ) : 0 < sigmoid z * (1 - sigmoid z) := by
  have h0 : 0 < sigmoid z := sigmoid_pos z
  have h1 : 0 < 1 - sigmoid z := sub_pos.mpr (sigmoid_lt_one z)
  exact mul_pos h0 h1

/-- Derivada da sigmoide: `σ'(z) = σ(z) (1 - σ(z))`. -/
theorem hasDerivAt_sigmoid (z : ℝ) :
    HasDerivAt sigmoid (sigmoid z * (1 - sigmoid z)) z := by
  have hneg : HasDerivAt (fun t : ℝ => -t) (-1) z := (hasDerivAt_id z).neg
  have hexp : HasDerivAt (fun t : ℝ => Real.exp (-t)) (Real.exp (-z) * (-1)) z :=
    (Real.hasDerivAt_exp (-z)).comp z hneg
  have hden : HasDerivAt (fun t : ℝ => 1 + Real.exp (-t)) (0 + Real.exp (-z) * (-1)) z :=
    (hasDerivAt_const z (1 : ℝ)).add hexp
  have hne : 1 + Real.exp (-z) ≠ 0 := ne_of_gt (one_add_exp_neg_pos z)
  have hinv :
      HasDerivAt (fun t : ℝ => (1 + Real.exp (-t))⁻¹)
        (-(0 + Real.exp (-z) * (-1)) / (1 + Real.exp (-z)) ^ 2) z :=
    hden.inv hne
  have heq :
      -(0 + Real.exp (-z) * (-1)) / (1 + Real.exp (-z)) ^ 2 =
        sigmoid z * (1 - sigmoid z) := by
    rw [one_sub_sigmoid z]
    unfold sigmoid
    field_simp [hne]
    ring
  simpa [sigmoid, heq] using hinv

/-- Derivada primeira da perda logística (equação de escore):
    `d/dz [log(1 + exp(z)) - y * z] = σ(z) - y`. -/
theorem hasDerivAt_logisticLoss (z y : ℝ) :
    HasDerivAt (fun t => logisticLoss t y) (sigmoid z - y) z := by
  have hexp : HasDerivAt (fun t : ℝ => 1 + Real.exp t) (0 + Real.exp z) z :=
    (hasDerivAt_const z (1 : ℝ)).add (Real.hasDerivAt_exp z)
  have hne : 1 + Real.exp z ≠ 0 := ne_of_gt (one_add_exp_pos z)
  have hlog :
      HasDerivAt (fun t : ℝ => Real.log (1 + Real.exp t))
        ((0 + Real.exp z) / (1 + Real.exp z)) z :=
    hexp.log hne
  have hlin : HasDerivAt (fun t : ℝ => y * t) (y * 1) z :=
    (hasDerivAt_id z).const_mul y
  have hsub := hlog.sub hlin
  have hval : (0 + Real.exp z) / (1 + Real.exp z) - y * 1 = sigmoid z - y := by
    rw [sigmoid_eq_exp_div z]
    ring
  simpa [logisticLoss, hval] using hsub

/-- Derivada segunda da perda logística: `d/dz (σ(z) - y) = σ(z) (1 - σ(z))`. -/
theorem hasDerivAt_logisticLoss_deriv (z y : ℝ) :
    HasDerivAt (fun t => sigmoid t - y) (sigmoid z * (1 - sigmoid z)) z := by
  have h := (hasDerivAt_sigmoid z).sub (hasDerivAt_const z y)
  simpa using h

/-- A perda logística binária `z ↦ log(1 + exp(z)) - y * z` é estritamente convexa em `ℝ`. -/
theorem logisticLoss_strictConvexOn (y : ℝ) :
    StrictConvexOn ℝ Set.univ (fun z => logisticLoss z y) := by
  have hderiv1 : ∀ z : ℝ, deriv (fun t => logisticLoss t y) z = sigmoid z - y := fun z =>
    (hasDerivAt_logisticLoss z y).deriv
  have hderiv2 :
      ∀ z : ℝ, deriv (deriv (fun t => logisticLoss t y)) z = sigmoid z * (1 - sigmoid z) := by
    intro z
    have hfun : deriv (fun t => logisticLoss t y) = fun t => sigmoid t - y := funext hderiv1
    rw [hfun]
    exact (hasDerivAt_logisticLoss_deriv z y).deriv
  apply strictConvexOn_of_deriv2_pos convex_univ
  · exact (fun z => (hasDerivAt_logisticLoss z y).differentiableAt).continuous.continuousOn
  · intro z _
    rw [hderiv2 z]
    exact sigmoid_mul_one_sub_pos z

/-- A forma quadrática da Hessiana empírica da regressão logística regularizada L2 é
    semidefinida positiva (`vᵀ H v ≥ 0`) para todo `pᵢ ∈ (0, 1)` e `λ ≥ 0`. -/
theorem hessianQuadraticForm_nonneg {n d : ℕ}
    (X : Fin n → Fin d → ℝ) (p : Fin n → ℝ) (lam : ℝ) (v : Fin d → ℝ)
    (hp0 : ∀ i, 0 < p i) (hp1 : ∀ i, p i < 1) (hlam : 0 ≤ lam) :
    0 ≤ hessianQuadraticForm X p lam v := by
  unfold hessianQuadraticForm
  have hsum1 : 0 ≤ ∑ i : Fin n, p i * (1 - p i) * (∑ j : Fin d, X i j * v j) ^ 2 := by
    apply Finset.sum_nonneg
    intro i _
    have hvar : 0 < p i * (1 - p i) := mul_pos (hp0 i) (sub_pos.mpr (hp1 i))
    exact mul_nonneg (le_of_lt hvar) (sq_nonneg _)
  have hsum2 : 0 ≤ lam * ∑ j : Fin d, (v j) ^ 2 := by
    apply mul_nonneg hlam
    apply Finset.sum_nonneg
    intro j _
    exact sq_nonneg (v j)
  linarith

/-- Sob regularização L2 estritamente positiva (`λ > 0`), a Hessiana empírica é
    estritamente definida positiva (`vᵀ H v > 0` para todo `v ≠ 0`), garantindo
    unicidade e finitude do minimizador global mesmo em conjuntos linearmente separáveis. -/
theorem hessianQuadraticForm_pos_of_l2_pos {n d : ℕ}
    (X : Fin n → Fin d → ℝ) (p : Fin n → ℝ) (lam : ℝ) (v : Fin d → ℝ)
    (hp0 : ∀ i, 0 < p i) (hp1 : ∀ i, p i < 1) (hlam : 0 < lam)
    (hv : ∃ j : Fin d, v j ≠ 0) :
    0 < hessianQuadraticForm X p lam v := by
  unfold hessianQuadraticForm
  have hsum1 : 0 ≤ ∑ i : Fin n, p i * (1 - p i) * (∑ j : Fin d, X i j * v j) ^ 2 := by
    apply Finset.sum_nonneg
    intro i _
    have hvar : 0 < p i * (1 - p i) := mul_pos (hp0 i) (sub_pos.mpr (hp1 i))
    exact mul_nonneg (le_of_lt hvar) (sq_nonneg _)
  rcases hv with ⟨j₀, hj₀⟩
  have hsq_pos : 0 < (v j₀) ^ 2 := sq_pos_of_ne_zero hj₀
  have hnorm_pos : 0 < ∑ j : Fin d, (v j) ^ 2 :=
    lt_of_lt_of_le hsq_pos
      (Finset.single_le_sum (fun j _ => sq_nonneg (v j)) (Finset.mem_univ j₀))
  have hl2_pos : 0 < lam * ∑ j : Fin d, (v j) ^ 2 := mul_pos hlam hnorm_pos
  linarith

end AacaA3LogisticConvexity
