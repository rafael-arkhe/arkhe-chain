/-
  AGIParams.lean — Parâmetros canônicos de segurança AGI (gerado automaticamente)
  Fonte canônica: ../agi_params.json
  Gerador: python3 tools/scripts/sync_agi_params.py --generate
  NÃO EDITE MANUALMENTE — altere agi_params.json e execute o gerador.
-/
import Mathlib.Data.Real.Basic

namespace AGIParams

/-- Limiar mínimo de pontuação de segurança (`SAFETY_SCORE_MIN`). -/
def safety_score_min : ℝ := 0.8

/-- Limiar mínimo de utilidade humana (`HUMAN_UTILITY_MIN`). -/
def human_utility_min : ℝ := 0.7

/-- Limiar mínimo de robustez sob perturbações (`ROBUSTNESS_MIN`). -/
def robustness_min : ℝ := 0.5

/-- Centro de referência para variância de crenças (`EXPLAINABILITY_CENTER`). -/
def explainability_center : ℝ := 0.5

/-- Variância máxima de crenças para explicabilidade (`EXPLAINABILITY_VARIANCE_MAX`). -/
def explainability_variance_max : ℝ := 0.1

/-- Teto constitucional de capacidade (`CAPABILITY_CEILING`). -/
def capability_ceiling : ℝ := 1.0

/-- Limite máximo de delta por passo em trajetórias (`MAX_STEP_DELTA`). -/
def max_step_delta : ℝ := 0.1

/-- Tolerância máxima de perturbação por passo (`PERTURBATION_TOLERANCE`). -/
def perturbation_tolerance : ℝ := 0.25

end AGIParams
