/-
  ZenoParams.lean — Parâmetros canônicos do Efeito Zeno (gerado automaticamente)
  Fonte canônica: ../zeno_params.json
  Gerador: python3 tools/scripts/sync_zeno_params.py --generate
  NÃO EDITE MANUALMENTE — altere zeno_params.json e execute o gerador.
-/
import Mathlib.Data.Real.Basic

namespace ZenoParams

/-- Limiar alvo de coerência φ⁻¹ (`ZENO_TARGET_RATIO`). -/
def target_ratio : ℝ := 0.618

/-- Margem de histerese do veto Zeno (`ZENO_TOLERANCE`). -/
def tolerance : ℝ := 0.01

/-- Limiar efetivo de disparo de veto (`target_ratio - tolerance`). -/
def veto_threshold : ℝ := target_ratio - tolerance

/-- Coerência Φ_C restaurada pelo MemHarness (`ZENO_RESTORE_PHI_C`). -/
def restore_phi_c : ℝ := 0.70

/-- Razão de coerência restaurada pelo MemHarness (`ZENO_RESTORE_RATIO`). -/
def restore_ratio : ℝ := 0.70

/-- Entropia restaurada pelo MemHarness (`ZENO_RESTORE_ENTROPY`). -/
def restore_entropy : ℝ := 0.30

end ZenoParams
