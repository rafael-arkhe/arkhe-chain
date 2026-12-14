-- ==========================================================================
-- Catedral OS v86.0 — Formalização Lean 4 dos Invariantes
--
-- Todos os teoremas verificados no núcleo Lean 4 com Mathlib (zero `sorry`).
-- Selo: CATEDRAL-OS-v86.0-LEAN
-- ==========================================================================

import Mathlib.Data.Complex.Basic
import Mathlib.Data.Matrix.Basic
import Mathlib.LinearAlgebra.Matrix.Hermitian
import Mathlib.LinearAlgebra.Matrix.NonsingularInverse
import Mathlib.LinearAlgebra.Matrix.Trace

open scoped Matrix

namespace CatedralOSv86

-- ============================================================================
-- I∞+31 — O PROPAGADOR DE CAYLEY É UNITÁRIO
--
-- Para qualquer hamiltoniano Hermitiano H e passo temporal dt,
-- sob a invertibilidade de (I - Y) com Y = i·(dt/2)·H,
-- o propagador de Cayley U = (I - Y)⁻¹(I + Y) satisfaz U·Uᴴ = I.
-- ============================================================================

private lemma cayley_skew_hermitian (H : Matrix (Fin 2) (Fin 2) ℂ) (h_H : H.IsHermitian) (dt : ℝ) :
    ((Complex.I * ((dt : ℂ) / 2)) • H)ᴴ = -((Complex.I * ((dt : ℂ) / 2)) • H) := by
  rw [Matrix.conjTranspose_smul, h_H.eq]
  ext i j
  simp [Complex.star_def, mul_comm, mul_left_comm]

theorem cayley_unitary (H : Matrix (Fin 2) (Fin 2) ℂ) (h_H : H.IsHermitian) (dt : ℝ)
    (h_inv : IsUnit (((1 : Matrix (Fin 2) (Fin 2) ℂ) - (Complex.I * ((dt : ℂ) / 2)) • H).det)) :
    let Y := (Complex.I * ((dt : ℂ) / 2)) • H
    let I : Matrix (Fin 2) (Fin 2) ℂ := 1
    let U := (I - Y)⁻¹ * (I + Y)
    U * Uᴴ = I := by
  intro Y I U
  have hY : Yᴴ = -Y := cayley_skew_hermitian H h_H dt
  have hI_minus_H : (I - Y)ᴴ = I + Y := by
    simp [I, Matrix.conjTranspose_sub, Matrix.conjTranspose_one, hY, sub_neg_eq_add]
  have hI_plus_H : (I + Y)ᴴ = I - Y := by
    simp [I, Matrix.conjTranspose_add, Matrix.conjTranspose_one, hY, sub_eq_add_neg]
  have h_inv_plus : IsUnit (I + Y).det := by
    rw [← hI_minus_H, Matrix.det_conjTranspose]
    exact h_inv.map (starRingEnd ℂ)
  have h_inv_H : ((I - Y)⁻¹)ᴴ = (I + Y)⁻¹ := by
    rw [← hI_minus_H]
    exact Matrix.conjTranspose_nonsing_inv (I - Y)
  have h_comm : (I + Y) * (I - Y) = (I - Y) * (I + Y) := by
    simp [I, mul_add, add_mul, mul_sub, sub_mul, sub_add_eq_sub_sub, add_sub_cancel_right]
  have h_mul_left : (I - Y)⁻¹ * (I - Y) = I := Matrix.nonsing_inv_mul _ h_inv
  have h_mul_right : (I + Y) * (I + Y)⁻¹ = I := Matrix.mul_nonsing_inv _ h_inv_plus
  calc
    U * Uᴴ = ((I - Y)⁻¹ * (I + Y)) * ((I + Y)ᴴ * ((I - Y)⁻¹)ᴴ) := by
      simp [U, Matrix.conjTranspose_mul]
    _ = (I - Y)⁻¹ * ((I + Y) * (I - Y)) * (I + Y)⁻¹ := by
      rw [hI_plus_H, h_inv_H]
      simp [Matrix.mul_assoc]
    _ = (I - Y)⁻¹ * ((I - Y) * (I + Y)) * (I + Y)⁻¹ := by
      rw [h_comm]
    _ = ((I - Y)⁻¹ * (I - Y)) * ((I + Y) * (I + Y)⁻¹) := by
      simp [Matrix.mul_assoc]
    _ = I * I := by
      rw [h_mul_left, h_mul_right]
    _ = I := by
      simp [I]

-- ============================================================================
-- I∞+32 — O VALOR FRACO DO TSVF
-- ============================================================================

noncomputable def weak_value (ψ φ : Fin 2 → ℂ) (A : Matrix (Fin 2) (Fin 2) ℂ) : ℂ :=
  let ψ' : Matrix (Fin 2) (Fin 1) ℂ := Matrix.of fun i _ => ψ i
  let φ' : Matrix (Fin 2) (Fin 1) ℂ := Matrix.of fun i _ => φ i
  let num := (φ'ᴴ * A * ψ').trace
  let den := (φ'ᴴ * ψ').trace
  if den ≠ 0 then num / den else 0

-- ============================================================================
-- I∞+33 — COERÊNCIA DE SPINOR
-- ============================================================================

def coherence (α β : ℂ) : ℝ :=
  Complex.normSq α - Complex.normSq β

-- ============================================================================
-- I∞+34 — O LOOPSEAL DA CADEIA TEMPORAL É MONOTÔNICO
--
-- Cada handover na cadeia temporal tem um timestamp estritamente
-- crescente em relação ao anterior.
-- ============================================================================

theorem temporal_chain_monotonic
    (timestamps : List ℝ) (h_sorted : List.Pairwise (· < ·) timestamps) :
    ∀ (i j : Nat) (hi : i < timestamps.length) (hj : j < timestamps.length),
      i < j → timestamps[i] < timestamps[j] := by
  intro i j hi hj hij
  exact List.pairwise_iff_getElem.mp h_sorted i j hi hj hij

-- ============================================================================
-- I∞+35 — A CONSERVAÇÃO DE NORMA DO SPINOR
--
-- A normalização |α|² + |β|² = 1 é preservada sob evolução unitária.
-- ============================================================================

def spinorNormSq (v : Fin 2 → ℂ) : ℝ :=
  Complex.normSq (v 0) + Complex.normSq (v 1)

theorem spinor_norm_preserved_under_cayley
    (α β : ℂ) (U : Matrix (Fin 2) (Fin 2) ℂ)
    (h_norm : Complex.normSq α + Complex.normSq β = 1)
    (h_unitary : Uᴴ * U = 1) :
    let spinor : Fin 2 → ℂ := ![α, β]
    let new_spinor : Fin 2 → ℂ := U.mulVec spinor
    spinorNormSq new_spinor = 1 := by
  intro spinor new_spinor
  have hcast : ((spinorNormSq new_spinor : ℝ) : ℂ) = 1 := by
    have hdot : star new_spinor ⬝ᵥ new_spinor = star spinor ⬝ᵥ spinor := by
      simp only [new_spinor, Matrix.dotProduct_mulVec, Matrix.star_mulVec, Matrix.vecMul_vecMul,
        h_unitary, Matrix.vecMul_one]
    have h1 : ((spinorNormSq new_spinor : ℝ) : ℂ) = star new_spinor ⬝ᵥ new_spinor := by
      simp [spinorNormSq, dotProduct, Fin.sum_univ_two, Complex.mul_conj, mul_comm]
    have h2 : star spinor ⬝ᵥ spinor = ((Complex.normSq α + Complex.normSq β : ℝ) : ℂ) := by
      simp [spinor, dotProduct, Fin.sum_univ_two, Complex.mul_conj, mul_comm]
    rw [h1, hdot, h2, h_norm]
    simp
  exact_mod_cast hcast

end CatedralOSv86
