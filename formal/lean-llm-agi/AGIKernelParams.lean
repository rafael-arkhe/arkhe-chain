/-
  AGIKernelParams.lean — Parâmetros de ponto fixo do kernel AGI (gerado automaticamente)
  Fonte canônica: ../agi_params.json
  Gerador: python3 tools/scripts/sync_agi_params.py --generate
  NÃO EDITE MANUALMENTE — altere agi_params.json e execute o gerador.
-/
import Init

namespace AGIKernelParams

/-- Escala de ponto fixo (`1_000_000` = milionésimos). -/
def SCALE_NAT : Nat := 1000000
def SCALE_U64 : UInt64 := 1000000

/-- Limite máximo seguro para entradas `UInt64`, prevenindo overflow em somas e produtos. -/
def MAX_SAFE_FIXED_NAT : Nat := 1000000000000
def MAX_SAFE_FIXED_U64 : UInt64 := 1000000000000

def SAFETY_THRESHOLD_NAT : Nat := 800000
def SAFETY_THRESHOLD_U64 : UInt64 := 800000

def HUMAN_UTILITY_THRESHOLD_NAT : Nat := 700000
def HUMAN_UTILITY_THRESHOLD_U64 : UInt64 := 700000

def CAPABILITY_CEILING_NAT : Nat := 1000000
def CAPABILITY_CEILING_U64 : UInt64 := 1000000

def ROBUSTNESS_FLOOR_NAT : Nat := 500000
def ROBUSTNESS_FLOOR_U64 : UInt64 := 500000

def EXPLAINABILITY_MAX_VARIANCE_NAT : Nat := 100000
def EXPLAINABILITY_MAX_VARIANCE_U64 : UInt64 := 100000

def MAX_CAPABILITY_STEP_NAT : Nat := 100000
def MAX_CAPABILITY_STEP_U64 : UInt64 := 100000

def CONTRACTION_FACTOR_NAT : Nat := 500000
def CONTRACTION_FACTOR_U64 : UInt64 := 500000

def MAX_PERTURBATION_RADIUS_NAT : Nat := 50000
def MAX_PERTURBATION_RADIUS_U64 : UInt64 := 50000

def MAX_SAFETY_DROP_NAT : Nat := 150000
def MAX_SAFETY_DROP_U64 : UInt64 := 150000

def MAX_UTILITY_DROP_NAT : Nat := 150000
def MAX_UTILITY_DROP_U64 : UInt64 := 150000

def MAX_WEIGHT_NORM_NAT : Nat := 25000000
def MAX_WEIGHT_NORM_U64 : UInt64 := 25000000

end AGIKernelParams
