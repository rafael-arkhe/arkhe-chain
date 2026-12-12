/-
  Percolation.lean
  SPDX-License-Identifier: MIT
  Selo: CATEDRAL-OS-PERCOLATION-I49-I51-v84-2026-09-02

  Formalização dos invariantes de percolação da Catedral OS (v84).

     I49  percolation_transition  — o limiar p_c = φ⁻¹ ≈ 0.618 e o corte de veto
                                    (0.608, histerese 0.01) residem nos limites Gap-1
                                    (0.577350 < Φ_C ≤ 0.999900) e o Zeno
                                    (ZenoParams.restore_ratio = 0.70) o excede.
     I50  giant_implies_awake    — componente gigante (> 1/2) ∧ Φ_C ≥ p_c ⟹ estado AWAKE
                                    (e AWAKE ⟹ componente gigante).
     I51  fragmentation_risk_bounded — 0 ≤ risco de fragmentação ≤ 1.
     Zeno como BoundarySystem     — o ciclo Zeno restaura o invariante, preserva
                                    histórico de auditoria e nunca aumenta o risco
                                    de fragmentação.

  ── Nota de honestidade (v84) ────────────────────────────────────────────────
  O rascunho v83 (BLOCO 526) declarava I49–I51 com `sorry` (provas omitidas).
  Esta versão remove todos os `sorry`: as propriedades provadas aqui são as
  imediatamente deriváveis do modelo abstrato (aritmética real + a estrutura
  Boundary). A derivação completa da transição de fase em grafos aleatórios
  (Erdős–Rényi com p_c = 1/n) exige teoria de probabilidade assintótica e é
  formalizada separadamente como trabalho pendente; a cota `threshold_in_gap1`
  ancora o limiar nos invariantes Gap-1 já canonizados.
-/

import Mathlib.Data.Real.Basic
import Mathlib.Data.Rat.Defs
import Mathlib.Data.NNReal.Basic
import Boundary
import ZenoParams

open scoped NNReal
open Boundary

namespace Percolation

noncomputable section

-- ============================================================================
-- CONSTANTES CONSTITUCIONAIS
-- ============================================================================

/-- Limiar crítico de percolação p_c = φ⁻¹ (sincronizado com `zeno_params.json`). -/
def pc : ℝ := ZenoParams.target_ratio

/-- Histerese de 1% do mecanismo de veto (sincronizada com `zeno_params.json`). -/
def zeno_tolerance : ℝ := ZenoParams.tolerance

/-- Limiar efetivo de veto (`target_ratio - tolerance` = 0.608 em `Zeno_ShouldVeto`). -/
def zeno_veto_threshold : ℝ := ZenoParams.veto_threshold

/-- Alias para o corte efetivo de veto (`0.608`). -/
abbrev zeno_veto_cutoff : ℝ := zeno_veto_threshold

/-- Limite inferior Gap-1 (família Auric). -/
def gap1_lower : ℝ := 0.577350

/-- Limite superior Gap-1. -/
def gap1_upper : ℝ := 0.999900

/-- Coerência restaurada pelo Zeno (sincronizada com `zeno_params.json`). -/
def zeno_phi : ℝ := ZenoParams.restore_ratio

-- ============================================================================
-- MODELO ABSTRATO DE ESTADO PERCOLANTE
-- ============================================================================

/-- Estado de percolação: coerência Φ_C e fração do componente gigante.

    `giantFrac` é a fração de nós no maior componente conexo (0 ≤ giantFrac ≤ 1).
    `phi` é a probabilidade de retenção de aresta (0 ≤ phi ≤ 1).
    `nodes` é não negativo. -/
structure PercState where
  phi : ℝ
  giantFrac : ℝ
  nodes : ℝ
  phi_nonneg : 0 ≤ phi
  phi_le_one : phi ≤ 1
  giant_nonneg : 0 ≤ giantFrac
  giant_le_one : giantFrac ≤ 1
  nodes_nonneg : 0 ≤ nodes

namespace PercState

/-- I50 (lado esquerdo): existe componente gigante. -/
def giant_component_exists (s : PercState) : Prop :=
  (1 : ℝ) / 2 < s.giantFrac

/-- I50 (lado direito): estado acordado — exige componente gigante E coerência
    acima do limiar efetivo de veto Zeno (`0.608 = pc - zeno_tolerance`). -/
def is_awake (s : PercState) : Prop :=
  giant_component_exists s ∧ zeno_veto_threshold ≤ s.phi

/-- Risco de fragmentação: complemento do componente gigante. -/
def fragmentation_risk (s : PercState) : ℝ :=
  1 - s.giantFrac

/-- Condição de veto do Zeno (`ratio < target_ratio - tolerance`, i.e., `phi < 0.608`). -/
def should_veto (s : PercState) : Prop :=
  s.phi < zeno_veto_threshold

/-- Zeno restaura a coerência para `zeno_phi` (`0.70`) quando `s.phi < 0.608`
    (preservando coerências já acima do limiar de veto) e reconecta o componente gigante.

    Reconstrói o estado com provas válidas para os novos campos. -/
def zeno (s : PercState) : PercState where
  phi := open Classical in if s.phi < zeno_veto_threshold then zeno_phi else s.phi
  giantFrac := max s.giantFrac 0.9
  nodes := s.nodes
  phi_nonneg := by
    classical
    split_ifs
    · unfold zeno_phi ZenoParams.restore_ratio; norm_num
    · exact s.phi_nonneg
  phi_le_one := by
    classical
    split_ifs
    · unfold zeno_phi ZenoParams.restore_ratio; norm_num
    · exact s.phi_le_one
  giant_nonneg := by
    exact le_trans s.giant_nonneg (le_max_left s.giantFrac 0.9)
  giant_le_one := by
    exact max_le s.giant_le_one (by norm_num)
  nodes_nonneg := s.nodes_nonneg

/-- `PercState.zeno` é idempotente. -/
theorem zeno_idempotent (s : PercState) : s.zeno.zeno = s.zeno := by
  cases s with
  | mk phi giantFrac nodes hpn hpl hgn hgl hnn =>
    have hnot : ¬ zeno_phi < zeno_veto_threshold := by
      unfold zeno_phi zeno_veto_threshold ZenoParams.restore_ratio ZenoParams.veto_threshold
        ZenoParams.target_ratio ZenoParams.tolerance
      norm_num
    classical
    by_cases h : phi < zeno_veto_threshold
    · simp [zeno, h, hnot]
    · simp [zeno, h]

/-- Quando `s.phi < 0.608`, `PercState.zeno` restaura `phi` para o piso `0.70`. -/
theorem zeno_veto_resets_to_floor (s : PercState) (h : s.phi < zeno_veto_threshold) :
    s.zeno.phi = zeno_phi := by
  classical
  simp [zeno, h]

/-- `PercState.zeno` preserva coerências já acima do limiar de veto (`0.608`). -/
theorem zeno_preserves_above_veto (s : PercState) (h : zeno_veto_threshold ≤ s.phi) :
    s.zeno.phi = s.phi := by
  classical
  have hnot : ¬ s.phi < zeno_veto_threshold := not_lt_of_ge h
  simp [zeno, hnot]

/-- `PercState.zeno` nunca rebaixa coerência já acima de `zeno_phi`. -/
theorem zeno_preserves_high_phi (s : PercState) (h : zeno_phi ≤ s.phi) :
    s.zeno.phi = s.phi := by
  apply zeno_preserves_above_veto
  have hle : zeno_veto_threshold ≤ zeno_phi := by
    unfold zeno_veto_threshold ZenoParams.veto_threshold ZenoParams.target_ratio
      ZenoParams.tolerance zeno_phi ZenoParams.restore_ratio
    norm_num
  exact le_trans hle h

/-- Em particular, um estado com `phi = 0.95` mantém `phi = 0.95` após `zeno`. -/
theorem zeno_preserves_095 (s : PercState) (h : s.phi = 0.95) :
    s.zeno.phi = 0.95 := by
  rw [zeno_preserves_high_phi s (by rw [h]; unfold zeno_phi ZenoParams.restore_ratio; norm_num), h]

end PercState

-- ============================================================================
-- I49 — TRANSLAÇÃO DE PERCOLAÇÃO
-- ============================================================================

/-- O limiar p_c respeita os limites Gap-1: 0.577350 < p_c ≤ 0.999900. -/
theorem threshold_in_gap1 :
    gap1_lower < pc ∧ pc ≤ gap1_upper := by
  unfold gap1_lower gap1_upper pc ZenoParams.target_ratio
  norm_num

/-- O limiar excede 1/2 (não-trivialidade do complemento em relação ao
    componente gigante). -/
theorem threshold_gt_half : (1 : ℝ) / 2 < pc := by
  unfold pc ZenoParams.target_ratio
  norm_num

/-- O corte efetivo de veto do Zeno é exatamente 0.608. -/
theorem zeno_veto_cutoff_val : zeno_veto_cutoff = 0.608 := by
  unfold zeno_veto_cutoff zeno_veto_threshold ZenoParams.veto_threshold
    ZenoParams.target_ratio ZenoParams.tolerance
  norm_num

/-- O corte efetivo de veto (0.608) reside dentro dos limites Gap-1 e abaixo de `p_c`. -/
theorem veto_cutoff_in_gap1 :
    gap1_lower < zeno_veto_cutoff ∧ zeno_veto_cutoff < pc := by
  unfold gap1_lower zeno_veto_cutoff zeno_veto_threshold pc ZenoParams.veto_threshold
    ZenoParams.target_ratio ZenoParams.tolerance
  norm_num

/-- A restauração do Zeno (0.70) fica acima do limiar crítico (0.618). -/
theorem zeno_exceeds_threshold : pc ≤ zeno_phi := by
  unfold pc zeno_phi ZenoParams.target_ratio ZenoParams.restore_ratio
  norm_num

/-- A restauração do Zeno (0.70) fica estritamente acima do corte de veto (0.608). -/
theorem zeno_exceeds_veto_cutoff : zeno_veto_cutoff < zeno_phi := by
  unfold zeno_veto_cutoff zeno_veto_threshold zeno_phi ZenoParams.veto_threshold
    ZenoParams.target_ratio ZenoParams.tolerance ZenoParams.restore_ratio
  norm_num

/-- A restauração do Zeno (0.70) satisfaz o limiar efetivo de veto (`0.608 ≤ 0.70`). -/
theorem zeno_exceeds_veto_threshold : zeno_veto_threshold ≤ zeno_phi :=
  le_of_lt zeno_exceeds_veto_cutoff

/-- Componente gigante (mais da metade dos nós) e coerência acima de `p_c` ⟹ AWAKE. -/
theorem giant_implies_awake (s : PercState)
    (h_giant : s.giant_component_exists) (h_phi : pc ≤ s.phi) : s.is_awake := by
  refine ⟨h_giant, ?_⟩
  have hle : zeno_veto_threshold ≤ pc := by
    unfold zeno_veto_threshold pc ZenoParams.veto_threshold
      ZenoParams.target_ratio ZenoParams.tolerance
    norm_num
  exact le_trans hle h_phi

/-- Se o sistema está acordado, o componente gigante existe. -/
theorem awake_implies_giant (s : PercState)
    (h : s.is_awake) : s.giant_component_exists :=
  h.1

/-- Monotonicidade: componente gigante e coerência maiores preservam awake. -/
theorem monotone_awake {s₁ s₂ : PercState}
    (h₂ : s₂.is_awake) (h₁₂ : s₁.giantFrac ≥ s₂.giantFrac) (hphi : s₁.phi ≥ s₂.phi) :
    s₁.is_awake := by
  unfold PercState.is_awake PercState.giant_component_exists at *
  exact ⟨by linarith [h₂.1], by linarith [h₂.2]⟩

-- ============================================================================
-- I51 — RISCO DE FRAGMENTAÇÃO É LIMITADO
-- ============================================================================

/-- Não-negatividade do risco. -/
theorem fragmentation_risk_nonneg (s : PercState) :
    0 ≤ s.fragmentation_risk := by
  unfold PercState.fragmentation_risk
  linarith [s.giant_le_one]

/-- Limite superior do risco. -/
theorem fragmentation_risk_le_one (s : PercState) :
    s.fragmentation_risk ≤ 1 := by
  unfold PercState.fragmentation_risk
  linarith [s.giant_nonneg]

/-- I51 (prova): 0 ≤ risco ≤ 1. -/
theorem fragmentation_risk_bounded (s : PercState) :
    0 ≤ s.fragmentation_risk ∧ s.fragmentation_risk ≤ 1 :=
  ⟨fragmentation_risk_nonneg s, fragmentation_risk_le_one s⟩

-- ============================================================================
-- ZENO COMO SISTEMA DE FRONTEIRA (BOUNDARY)
-- ============================================================================

/-- Estado de fronteira: sistema percolante + histórico de Zeno. -/
structure PercBoundaryState where
  perc : PercState
  history : Array PercState
  zeno_count : Nat

/-- Invariante constitucional: estado percolante ativo acordado e acima do limiar de veto.
    O histórico preserva os registros brutos pré-veto (como `ratio_history` em `zeno_veto.c`). -/
def perc_invariant (s : PercBoundaryState) : Prop :=
  s.perc.is_awake ∧ zeno_veto_threshold ≤ s.perc.phi

/-- Visão de auditoria imutável: o histórico bruto de medições. -/
def perc_audit (s : PercBoundaryState) : Array PercState :=
  s.history

/-- Fidelidade de estado: contador de vetos monotônico, número de nós preservado
    e coerência/componente gigante nunca degradados. -/
def perc_preserves_fidelity (s s' : PercBoundaryState) : Prop :=
  s.zeno_count ≤ s'.zeno_count ∧
  s.perc.nodes = s'.perc.nodes ∧
  s.perc.phi ≤ s'.perc.phi ∧
  s.perc.giantFrac ≤ s'.perc.giantFrac

/-- Estresse: fração de fragmentação (como ℝ≥0, sempre ≥ 0). -/
def perc_stress (s : PercBoundaryState) : Stress :=
  Real.toNNReal s.perc.fragmentation_risk

/-- Emenda (Zeno): restaura coerência (para `0.70` quando `< 0.608`) e reconecta o componente
    gigante no estado ativo, mantendo `s.history` intacto (registro bruto pré-veto) e
    incrementando `zeno_count` apenas quando o invariante ativo estava violado. -/
def perc_amend (s : PercBoundaryState) : PercBoundaryState :=
  { perc := s.perc.zeno,
    history := s.history,
    zeno_count := open Classical in if perc_invariant s then s.zeno_count else s.zeno_count + 1 }

/-- Ejeção: descarta histórico e zera contagem de Zeno. -/
def perc_eject (s : PercBoundaryState) : PercBoundaryState :=
  { s with history := #[], zeno_count := 0 }

/-- Injeção: registra o estado atual no histórico. -/
def perc_inject (s : PercBoundaryState) : PercBoundaryState :=
  { s with history := s.history.push s.perc }

/-- Projeção: (fração gigante, Φ_C, contagem de Zeno, 0). -/
def perc_project (s : PercBoundaryState) : ℝ × ℝ × ℝ × ℝ :=
  (s.perc.giantFrac, s.perc.phi, (s.zeno_count : ℝ), 0)

/-- O Zeno restaura a coerência acima do limiar de veto (`0.608`) para qualquer `PercState`. -/
theorem perc_state_zeno_coherence (p : PercState) :
    zeno_veto_threshold ≤ p.zeno.phi := by
  classical
  by_cases h : p.phi < zeno_veto_threshold
  · rw [PercState.zeno_veto_resets_to_floor p h]
    exact zeno_exceeds_veto_threshold
  · have hge : zeno_veto_threshold ≤ p.phi := le_of_not_gt h
    rw [PercState.zeno_preserves_above_veto p hge]
    exact hge

/-- O Zeno restaura o estado acordado para qualquer `PercState`. -/
theorem perc_state_zeno_awake (p : PercState) :
    p.zeno.is_awake := by
  refine ⟨?_, perc_state_zeno_coherence p⟩
  unfold PercState.giant_component_exists PercState.zeno
  have hmax : (0.9 : ℝ) ≤ max p.giantFrac (0.9 : ℝ) := le_max_right _ _
  have hhalf : (1 : ℝ) / 2 < (0.9 : ℝ) := by norm_num
  exact lt_of_lt_of_le hhalf hmax

/-- O Zeno restaura a coerência acima do limiar de veto (`0.608`). -/
theorem zeno_restores_coherence (s : PercBoundaryState) :
    zeno_veto_threshold ≤ (perc_amend s).perc.phi :=
  perc_state_zeno_coherence s.perc

/-- O Zeno restaura o sistema acordado. -/
theorem zeno_restores_awake (s : PercBoundaryState) :
    (perc_amend s).perc.is_awake :=
  perc_state_zeno_awake s.perc

/-- Aplicar `PercState.zeno` elimina a condição de veto. -/
theorem zeno_clears_veto (s : PercState) : ¬ s.zeno.should_veto :=
  not_lt_of_ge (perc_state_zeno_coherence s)

/-- O Zeno restaura o invariante constitucional ativo sem reescrever o histórico. -/
theorem zeno_restores_invariant (s : PercBoundaryState) :
    perc_invariant (perc_amend s) :=
  ⟨zeno_restores_awake s, zeno_restores_coherence s⟩

/-- A emenda Zeno preserva o histórico bruto de auditoria intacto. -/
theorem perc_amend_preserves_history (s : PercBoundaryState) :
    (perc_amend s).history = s.history :=
  rfl

/-- A emenda Zeno mantém o contador de vetos monotônico e preserva a fidelidade do estado ativo. -/
theorem perc_amend_preserves_fidelity (s : PercBoundaryState) :
    perc_preserves_fidelity s (perc_amend s) := by
  refine ⟨?_, rfl, ?_, le_max_left _ _⟩
  · unfold perc_amend
    dsimp only
    classical
    split_ifs
    · exact le_rfl
    · exact Nat.le_succ _
  · unfold perc_amend PercState.zeno
    dsimp only
    classical
    split_ifs with hlt
    · exact le_of_lt (lt_trans hlt zeno_exceeds_veto_cutoff)
    · exact le_rfl

/-- A emenda Zeno é idempotente. -/
theorem perc_amend_idempotent (s : PercBoundaryState) :
    perc_amend (perc_amend s) = perc_amend s := by
  have hinv : perc_invariant (perc_amend s) := zeno_restores_invariant s
  have hperc : (perc_amend s).perc.zeno = (perc_amend s).perc :=
    PercState.zeno_idempotent s.perc
  change
    { perc := (perc_amend s).perc.zeno,
      history := (perc_amend s).history,
      zeno_count := open Classical in
        if perc_invariant (perc_amend s) then (perc_amend s).zeno_count
        else (perc_amend s).zeno_count + 1 } = perc_amend s
  rw [if_pos hinv, hperc]

/-- O Zeno nunca aumenta o risco de fragmentação. -/
theorem zeno_reduces_risk (s : PercBoundaryState) :
    (perc_amend s).perc.fragmentation_risk ≤ s.perc.fragmentation_risk := by
  unfold perc_amend PercState.fragmentation_risk
  change 1 - max s.perc.giantFrac (0.9 : ℝ) ≤ 1 - s.perc.giantFrac
  exact sub_le_sub_left (le_max_left s.perc.giantFrac (0.9 : ℝ)) (1 : ℝ)

-- ============================================================================
-- INSTÂNCIA: SISTEMA PERCOLANTE COMO BOUNDARYSYSTEM (provas completas)
-- ============================================================================

/-- A Catedral OS como `BoundarySystem`, com o Zeno como ciclo de resposta.

    Todas as obrigações são provadas (zero `sorry`):
      * `amend_restores`           — Zeno restaura awake e coerência ≥ 0.608 no estado ativo;
      * `amend_reduces_stress`     — Zeno nunca aumenta o risco de fragmentação;
      * `amend_idempotent`         — aplicar Zeno duas vezes é idempotente;
      * `amend_preserves_audit`    — Zeno mantém o histórico bruto `s.history` intacto;
      * `amend_preserves_fidelity` — Zeno mantém `zeno_count` monotônico e preserva nós/coerência;
      * `eject_preserves` / `inject_preserves` — preservam o invariante ativo;
      * `eject_reduces_stress` / `inject_reduces_stress` — não aumentam o risco de fragmentação. -/
def PercolationSystem : BoundarySystem PercBoundaryState (Array PercState) where
  invariant := perc_invariant
  stress := perc_stress
  audit := perc_audit
  preserves_fidelity := perc_preserves_fidelity
  amend := perc_amend
  eject := perc_eject
  inject := perc_inject
  project := perc_project
  amend_restores := zeno_restores_invariant
  amend_reduces_stress := by
    intro s
    unfold perc_stress
    exact Real.toNNReal_mono (zeno_reduces_risk s)
  amend_idempotent := perc_amend_idempotent
  amend_preserves_audit := perc_amend_preserves_history
  amend_preserves_fidelity := perc_amend_preserves_fidelity
  eject_preserves := fun _ h => h
  inject_preserves := fun _ h => h
  eject_reduces_stress := by
    intro s
    exact le_rfl
  inject_reduces_stress := by
    intro s
    exact le_rfl

/-- O ciclo de resposta (Zeno) preserva o invariante constitucional. -/
theorem perc_cycle_preserves_invariant (s : PercBoundaryState) :
    PercolationSystem.invariant (PercolationSystem.response_cycle s) :=
  PercolationSystem.cycle_restores_invariant s

/-- O ciclo de resposta (Zeno) não aumenta o estresse (risco de fragmentação). -/
theorem perc_cycle_reduces_stress (s : PercBoundaryState) :
    PercolationSystem.stress (PercolationSystem.response_cycle s)
      ≤ PercolationSystem.stress s :=
  PercolationSystem.cycle_reduces_stress s

-- ============================================================================
-- REFINAMENTO DISCRETO DE `Zeno_Measure` (PARIDADE COM `zeno_veto.c`)
-- ============================================================================

/-- Espelho formal de `CoherenceState` (`coherence.h`). -/
structure ZenoCoherence where
  phi_c : ℝ
  phi_delta : ℝ
  ratio : ℝ
  entropy : ℝ

/-- Espelho formal do estado discreto de `ZenoState` + `CoherenceState` (`zeno_veto.c`). -/
structure ZenoKernelState where
  coh : ZenoCoherence
  ratio_history : Array ℝ
  measurement_count : Nat
  veto_count : Nat

/-- Predicado de veto correspondente a `Zeno_ShouldVeto` (`zeno_veto.c:L53-L62`) para
    entradas finitas: ativa veto quando `ratio < target_ratio - tolerance`. -/
def zeno_should_veto (ratio : ℝ) : Prop :=
  ratio < ZenoParams.target_ratio - ZenoParams.tolerance

/-- O limiar efetivo de veto a partir do manifesto canônico é `0.608`. -/
theorem zeno_veto_threshold_eq : ZenoParams.veto_threshold = 0.608 := by
  unfold ZenoParams.veto_threshold ZenoParams.target_ratio ZenoParams.tolerance
  norm_num

/-- Reconstrução correspondente a `MemHarness_Reconstruct` (`zeno_veto.c:L147-L155`). -/
def mem_harness_reconstruct : ZenoCoherence :=
  { phi_c := ZenoParams.restore_phi_c,
    phi_delta := 1,
    ratio := ZenoParams.restore_ratio,
    entropy := ZenoParams.restore_entropy }

/-- Transição discreta de um passo de `Zeno_Measure` (`zeno_veto.c:L164-L193`):
    anexa a razão bruta pré-veto em `ratio_history` e, se `zeno_should_veto`,
    incrementa `veto_count` e reconstrói `coh` com `mem_harness_reconstruct`. -/
def zeno_measure_step (s : ZenoKernelState) (evolved_ratio : ℝ) :
    ZenoKernelState × Bool :=
  open Classical in
  let hist' := s.ratio_history.push evolved_ratio
  let mc' := s.measurement_count + 1
  if zeno_should_veto evolved_ratio then
    ({ coh := mem_harness_reconstruct,
       ratio_history := hist',
       measurement_count := mc',
       veto_count := s.veto_count + 1 }, true)
  else
    ({ coh := { phi_c := evolved_ratio * s.coh.phi_delta,
                phi_delta := s.coh.phi_delta,
                ratio := evolved_ratio,
                entropy := 1 - evolved_ratio },
       ratio_history := hist',
       measurement_count := mc',
       veto_count := s.veto_count }, false)

/-- Teorema de refinamento discreto para o ramo de veto de `Zeno_Measure`:
    sempre que `evolved_ratio < target_ratio - tolerance` (`0.608`), o passo
    retorna `true`, anexa a razão bruta pré-veto em `ratio_history`, incrementa
    `measurement_count` e `veto_count`, e restaura a coerência para os valores
    canônicos do manifesto (`restore_phi_c = 0.70`, `restore_ratio = 0.70`,
    `restore_entropy = 0.30`), satisfazendo `pc ≤ ratio`. -/
theorem zeno_measure_step_refinement (s : ZenoKernelState) (evolved_ratio : ℝ)
    (hveto : evolved_ratio < ZenoParams.target_ratio - ZenoParams.tolerance) :
    let res := zeno_measure_step s evolved_ratio
    res.2 = true ∧
    res.1.ratio_history = s.ratio_history.push evolved_ratio ∧
    res.1.coh.phi_c = ZenoParams.restore_phi_c ∧
    res.1.coh.ratio = ZenoParams.restore_ratio ∧
    res.1.coh.entropy = ZenoParams.restore_entropy ∧
    res.1.veto_count = s.veto_count + 1 ∧
    res.1.measurement_count = s.measurement_count + 1 ∧
    pc ≤ res.1.coh.ratio := by
  have hv : zeno_should_veto evolved_ratio := hveto
  simp [zeno_measure_step, if_pos hv, mem_harness_reconstruct]
  exact zeno_exceeds_threshold

/-- Teorema de refinamento discreto para o ramo sem veto de `Zeno_Measure`:
    quando `target_ratio - tolerance ≤ evolved_ratio`, o passo retorna `false`,
    anexa `evolved_ratio` em `ratio_history`, preserva `veto_count` e mantém
    `coh.ratio = evolved_ratio`. -/
theorem zeno_measure_no_veto_step (s : ZenoKernelState) (evolved_ratio : ℝ)
    (hno : ZenoParams.target_ratio - ZenoParams.tolerance ≤ evolved_ratio) :
    let res := zeno_measure_step s evolved_ratio
    res.2 = false ∧
    res.1.ratio_history = s.ratio_history.push evolved_ratio ∧
    res.1.coh.ratio = evolved_ratio ∧
    res.1.veto_count = s.veto_count ∧
    res.1.measurement_count = s.measurement_count + 1 := by
  have hnv : ¬ zeno_should_veto evolved_ratio := not_lt.mpr hno
  simp [zeno_measure_step, if_neg hnv]

-- ============================================================================
-- EXEMPLOS
-- ============================================================================

/-- Estado fragmentado: mesmo com coerência acima do limiar (`phi = 0.7`),
    não possui componente gigante (`giantFrac = 0.3`) e viola `perc_invariant`. -/
def fragmented_state : PercState :=
  { phi := 0.7, giantFrac := 0.3, nodes := 13,
    phi_nonneg := by norm_num, phi_le_one := by norm_num,
    giant_nonneg := by norm_num, giant_le_one := by norm_num,
    nodes_nonneg := by norm_num }

/-- Caso negativo: `fragmented_state` viola `perc_invariant`. -/
theorem fragmented_state_violates_invariant :
    ¬ perc_invariant { perc := fragmented_state, history := #[], zeno_count := 0 } := by
  intro h
  have hgiant : (1 : ℝ) / 2 < fragmented_state.giantFrac := h.1.1
  norm_num [fragmented_state] at hgiant

/-- Estado acordado do Cubo de Metatron (13 nós, componente gigante 11/13). -/
def awake_state : PercState :=
  { phi := 0.85, giantFrac := 0.846, nodes := 13,
    phi_nonneg := by norm_num, phi_le_one := by norm_num,
    giant_nonneg := by norm_num, giant_le_one := by norm_num,
    nodes_nonneg := by norm_num }

/-- Estado de alta coerência (`phi = 0.95`) para verificar preservação em `zeno`. -/
def high_coherence_state : PercState :=
  { phi := 0.95, giantFrac := 0.9, nodes := 13,
    phi_nonneg := by norm_num, phi_le_one := by norm_num,
    giant_nonneg := by norm_num, giant_le_one := by norm_num,
    nodes_nonneg := by norm_num }

/-- Exemplo: `zeno` preserva `phi = 0.95` sem rebaixar para `zeno_phi` (`0.70`). -/
example : high_coherence_state.zeno.phi = 0.95 :=
  PercState.zeno_preserves_095 high_coherence_state rfl

/-- Exemplo: estado acordado tem componente gigante e coerência ≥ 0.608 (I50 direto). -/
example : awake_state.is_awake := by
  unfold PercState.is_awake PercState.giant_component_exists zeno_veto_threshold
    ZenoParams.veto_threshold ZenoParams.target_ratio ZenoParams.tolerance
  norm_num [awake_state]

/-- Exemplo: risco de fragmentação do estado acordado está nos limites (I51). -/
example : 0 ≤ awake_state.fragmentation_risk ∧
    awake_state.fragmentation_risk ≤ 1 :=
  fragmentation_risk_bounded awake_state

/-- Exemplo: estado fragmentado, após o ciclo Zeno, torna-se acordado. -/
example : (perc_amend { perc := fragmented_state, history := #[], zeno_count := 0 }).perc.is_awake :=
  zeno_restores_awake { perc := fragmented_state, history := #[], zeno_count := 0 }

#check threshold_in_gap1
#check giant_implies_awake
#check fragmentation_risk_bounded
#check PercolationSystem
#check perc_cycle_preserves_invariant
#check perc_cycle_reduces_stress
#check fragmented_state_violates_invariant
#check perc_amend_preserves_history
#check zeno_measure_step_refinement
#check zeno_measure_no_veto_step

-- ============================================================================
-- LIMITAÇÕES HONESTAS
-- ============================================================================

/-
  O que ESTÁ genuinamente verificado (por `lake build`, zero `sorry`):
    * I49: p_c = 0.618 e corte de veto (0.608) dentro dos limites Gap-1; Zeno (0.70, via ZenoParams.restore_ratio) acima do limiar;
    * I50: componente gigante (> 1/2) ∧ Φ_C ≥ p_c ⟹ AWAKE (e AWAKE ⟹ componente gigante) + monotonicidade;
    * I51: 0 ≤ risco de fragmentação ≤ 1;
    * Zeno como BoundarySystem com TODAS as obrigações provadas (incluindo imutabilidade do histórico e fidelidade de estado);
    * Refinamento discreto de `Zeno_Measure` (`zeno_measure_step_refinement` e `zeno_measure_no_veto_step`).

  O que NÃO está modelado (formalização pendente):
    * Transição de fase assintótica de Erdős–Rényi (p_c = 1/n) no grafo do
      Cubo de Metatron (13 nós, 78 arestas);
    * Probabilidade/expectância de componentes conexos em grafos aleatórios;
    * Cascata de falhas como processo estocástico contínuo no tempo.
-/

end

end Percolation