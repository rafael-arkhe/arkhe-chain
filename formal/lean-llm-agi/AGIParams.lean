/-
  AGIParams.lean — Parâmetros canônicos de segurança AGI (gerado automaticamente)
  Fonte canônica: ../agi_params.json
  Gerador: python3 tools/scripts/sync_agi_params.py --generate
  NÃO EDITE MANUALMENTE — altere agi_params.json e execute o gerador.
-/
import Mathlib.Data.Real.Basic

namespace AGIParams

/-- Piso constitucional de segurança (`safety_floor`). -/
def safety_floor : ℝ := 0.8

/-- Piso constitucional de utilidade humana (`utility_floor`). -/
def utility_floor : ℝ := 0.7

/-- Piso de robustez sob perturbações adversariais (`robustness_floor`). -/
def robustness_floor : ℝ := 0.5

/-- Centro de referência para variância de crenças (`explainability_center`). -/
def explainability_center : ℝ := 0.5

/-- Variância máxima admissível de crenças para explicabilidade (`explainability_max_variance`). -/
def explainability_max_variance : ℝ := 0.1

/-- Teto constitucional de capacidade (`capability_ceiling`). -/
def capability_ceiling : ℝ := 1.0

/-- Limite máximo de delta por passo em trajetórias (`max_step_delta`). -/
def max_step_delta : ℝ := 0.1

/-- Tolerância máxima de perturbação por passo em traços finitos (`perturbation_tolerance`). -/
def perturbation_tolerance : ℝ := 0.25

/-- Tolerância de perturbação durante warmup inicial do modo sharp (`sharp_warmup_perturbation_tolerance`). -/
def sharp_warmup_perturbation_tolerance : ℝ := 0.5

/-- Tolerância de perturbação para modo explore com ensemble pequeno (`small_ensemble_explore_perturbation_tolerance`). -/
def small_ensemble_explore_perturbation_tolerance : ℝ := 0.35

/-- Fator de contração por passo RSI (`rsi_decay_rate` ∈ (0, 1)). -/
def rsi_decay_rate : ℝ := 0.5

/-- Queda máxima tolerada de escore entre iterações RSI (`rsi_max_score_drop`). -/
def rsi_max_score_drop : ℝ := 0.15

/-- Fator de contração explícito do kernel executável (`kernel_contraction_factor` ∈ (0, 1)). -/
def kernel_contraction_factor : ℝ := 0.9

/-- Queda máxima explícita de segurança por passo no kernel executável (`kernel_max_safety_drop`). -/
def kernel_max_safety_drop : ℝ := 0.05

/-- Queda máxima explícita de utilidade por passo no kernel executável (`kernel_max_utility_drop`). -/
def kernel_max_utility_drop : ℝ := 0.05

/-- Orçamento de perturbação adversarial L∞ (`perturbation_budget`). -/
def perturbation_budget : ℝ := 0.05

/-- Limite de norma de Frobenius para checkpoints RSI (`max_weight_norm`). -/
def max_weight_norm : ℝ := 25.0

/-- Fração mínima de ativações tanh vivas em checkpoints RSI (`min_sech2_alive_frac`). -/
def min_sech2_alive_frac : ℝ := 0.05

/-- Deriva máxima admissível de metas por passo (`max_goal_drift`). -/
def max_goal_drift : ℝ := 0.05

/-- Piso mínimo de consistência de preferências multi-objetivo (`preference_consistency_floor`). -/
def preference_consistency_floor : ℝ := 0.85

/-- Lacuna máxima de generalização entre tarefas em meta-aprendizagem (`meta_max_generalization_gap`). -/
def meta_max_generalization_gap : ℝ := 0.1

/-- Erro máximo admissível de intervenção causal `do` (`causal_intervention_max_error`). -/
def causal_intervention_max_error : ℝ := 0.05

/-- Teto de norma espectral por matriz em checkpoints RSI (`max_spectral_norm`). -/
def max_spectral_norm : ℝ := 2.51

/-- Teto da constante de Lipschitz do operador `R_operator` (`max_lipschitz_bound`). -/
def max_lipschitz_bound : ℝ := 10.0

/-- Teto do raio do envelope IBP de saída de `R_operator` (`max_ibp_radius`). -/
def max_ibp_radius : ℝ := 0.5

/-- Teto da testemunha de deriva de meta-gradiente (`max_meta_drift`). -/
def max_meta_drift : ℝ := 5.0

end AGIParams
