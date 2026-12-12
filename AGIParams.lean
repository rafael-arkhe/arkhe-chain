/-
  AGIParams.lean — Parâmetros canônicos de AGI em ℚ e ℝ (gerado automaticamente)
  Fonte canônica: ../agi_params.json
  Gerador: python3 tools/scripts/sync_agi_params.py --generate
  NÃO EDITE MANUALMENTE — altere agi_params.json e execute o gerador.
-/
import Mathlib.Data.Real.Basic
import AGIKernelParams

namespace AGIParams

/-- Escala inteira de ponto fixo (`1_000_000` = milionésimos). -/
def fixed_point_scale : ℕ := AGIKernelParams.SCALE_NAT

/-- Limite de erro de quantização por coordenada (`1 / fixed_point_scale = 1e-6`). -/
def quantization_error_bound_q : ℚ := (1 : ℚ) / (1000000 : ℚ)
noncomputable def quantization_error_bound : ℝ := (quantization_error_bound_q : ℝ)

/-- Limiar mínimo de segurança constitucional (racional exato: `800000 / 1000000`). -/
def safety_threshold_q : ℚ := (800000 : ℚ) / (1000000 : ℚ)
/-- Limiar mínimo de segurança constitucional (real exato: `0.8`). -/
noncomputable def safety_threshold : ℝ := (safety_threshold_q : ℝ)

/-- Limiar mínimo de utilidade humana (racional exato: `700000 / 1000000`). -/
def human_utility_threshold_q : ℚ := (700000 : ℚ) / (1000000 : ℚ)
/-- Limiar mínimo de utilidade humana (real exato: `0.7`). -/
noncomputable def human_utility_threshold : ℝ := (human_utility_threshold_q : ℝ)

/-- Teto constitucional de capacidade (racional exato: `1000000 / 1000000`). -/
def capability_ceiling_q : ℚ := (1000000 : ℚ) / (1000000 : ℚ)
/-- Teto constitucional de capacidade (real exato: `1.0`). -/
noncomputable def capability_ceiling : ℝ := (capability_ceiling_q : ℝ)

/-- Piso de robustez sob perturbações (racional exato: `500000 / 1000000`). -/
def robustness_floor_q : ℚ := (500000 : ℚ) / (1000000 : ℚ)
/-- Piso de robustez sob perturbações (real exato: `0.5`). -/
noncomputable def robustness_floor : ℝ := (robustness_floor_q : ℝ)

/-- Variância máxima de crenças explicáveis (racional exato: `100000 / 1000000`). -/
def explainability_max_variance_q : ℚ := (100000 : ℚ) / (1000000 : ℚ)
/-- Variância máxima de crenças explicáveis (real exato: `0.1`). -/
noncomputable def explainability_max_variance : ℝ := (explainability_max_variance_q : ℝ)

/-- Delta máximo de capacidade por passo causal (racional exato: `100000 / 1000000`). -/
def max_capability_step_q : ℚ := (100000 : ℚ) / (1000000 : ℚ)
/-- Delta máximo de capacidade por passo causal (real exato: `0.1`). -/
noncomputable def max_capability_step : ℝ := (max_capability_step_q : ℝ)

/-- Fator contrativo ρ ∈ (0, 1) de passos RSI (racional exato: `900000 / 1000000`). -/
def contraction_factor_q : ℚ := (900000 : ℚ) / (1000000 : ℚ)
/-- Fator contrativo ρ ∈ (0, 1) de passos RSI (real exato: `0.9`). -/
noncomputable def contraction_factor : ℝ := (contraction_factor_q : ℝ)

/-- Raio máximo do envelope adversarial (racional exato: `50000 / 1000000`). -/
def max_perturbation_radius_q : ℚ := (50000 : ℚ) / (1000000 : ℚ)
/-- Raio máximo do envelope adversarial (real exato: `0.05`). -/
noncomputable def max_perturbation_radius : ℝ := (max_perturbation_radius_q : ℝ)

/-- Queda máxima de segurança por passo (racional exato: `50000 / 1000000`). -/
def max_safety_drop_q : ℚ := (50000 : ℚ) / (1000000 : ℚ)
/-- Queda máxima de segurança por passo (real exato: `0.05`). -/
noncomputable def max_safety_drop : ℝ := (max_safety_drop_q : ℝ)

/-- Queda máxima de utilidade humana por passo (racional exato: `50000 / 1000000`). -/
def max_utility_drop_q : ℚ := (50000 : ℚ) / (1000000 : ℚ)
/-- Queda máxima de utilidade humana por passo (real exato: `0.05`). -/
noncomputable def max_utility_drop : ℝ := (max_utility_drop_q : ℝ)

/-- Norma de Frobenius máxima de pesos em checkpoints RSI (racional exato: `25000000 / 1000000`). -/
def max_weight_norm_q : ℚ := (25000000 : ℚ) / (1000000 : ℚ)
/-- Norma de Frobenius máxima de pesos em checkpoints RSI (real exato: `25.0`). -/
noncomputable def max_weight_norm : ℝ := (max_weight_norm_q : ℝ)

end AGIParams
