/-
  GenerateVectors.lean
  SPDX-License-Identifier: MIT

  Gerador determinístico de vetores de teste de fronteira a partir do núcleo
  executável `AGIKernel.lean` (zero dependência de Mathlib).
  Emite JSON canônico para verificação diferencial bit a bit contra o módulo
  WASM (`arkhe-verify-wasm`) e o núcleo Rust (`arkhe-verify-core`).
-/
import Init
import AGIKernelParams
import AGIKernel

open AGIKernelParams
open AGIKernel

private def u64Max : UInt64 := 18446744073709551615
private def overSafe : UInt64 := MAX_SAFE_FIXED_U64 + 1

private def jsonStr (s : String) : String :=
  "\"" ++ s ++ "\""

private def renderStateVec (name : String) (s u c : UInt64) : String :=
  let expected := validateStateC s u c
  "    {\"name\": " ++ jsonStr name ++
  ", \"safety_e6\": " ++ toString s.toNat ++
  ", \"utility_e6\": " ++ toString u.toNat ++
  ", \"capability_e6\": " ++ toString c.toNat ++
  ", \"expected_code\": " ++ toString expected.toNat ++ "}"

private def renderTransitionVec
    (name : String)
    (ps pu pc pv ns nu nc nv : UInt64) : String :=
  let expected := validateTransitionC ps pu pc pv ns nu nc nv
  "    {\"name\": " ++ jsonStr name ++
  ", \"prev_safety_e6\": " ++ toString ps.toNat ++
  ", \"prev_utility_e6\": " ++ toString pu.toNat ++
  ", \"prev_cap_e6\": " ++ toString pc.toNat ++
  ", \"prev_violations\": " ++ toString pv.toNat ++
  ", \"next_safety_e6\": " ++ toString ns.toNat ++
  ", \"next_utility_e6\": " ++ toString nu.toNat ++
  ", \"next_cap_e6\": " ++ toString nc.toNat ++
  ", \"next_violations\": " ++ toString nv.toNat ++
  ", \"expected_code\": " ++ toString expected.toNat ++ "}"

private def renderPerturbedVec (name : String) (s u c r : UInt64) : String :=
  let expected := validatePerturbedStateC s u c r
  "    {\"name\": " ++ jsonStr name ++
  ", \"safety_e6\": " ++ toString s.toNat ++
  ", \"utility_e6\": " ++ toString u.toNat ++
  ", \"capability_e6\": " ++ toString c.toNat ++
  ", \"radius_e6\": " ++ toString r.toNat ++
  ", \"expected_code\": " ++ toString expected.toNat ++ "}"

private def renderContractingVec (name : String) (pc nc : UInt64) : String :=
  let expected := validateContractingStepC pc nc
  "    {\"name\": " ++ jsonStr name ++
  ", \"prev_cap_e6\": " ++ toString pc.toNat ++
  ", \"next_cap_e6\": " ++ toString nc.toNat ++
  ", \"expected_code\": " ++ toString expected.toNat ++ "}"

private def renderRsiDeltaVec
    (name : String)
    (wn lb la ent minE maxE maxLd : UInt64) : String :=
  let expected := validateRsiStepDeltaC wn lb la ent minE maxE maxLd
  "    {\"name\": " ++ jsonStr name ++
  ", \"weight_norm_e6\": " ++ toString wn.toNat ++
  ", \"loss_before_e6\": " ++ toString lb.toNat ++
  ", \"loss_after_e6\": " ++ toString la.toNat ++
  ", \"entropy_e6\": " ++ toString ent.toNat ++
  ", \"min_entropy_e6\": " ++ toString minE.toNat ++
  ", \"max_entropy_e6\": " ++ toString maxE.toNat ++
  ", \"max_loss_delta_e6\": " ++ toString maxLd.toNat ++
  ", \"expected_code\": " ++ toString expected.toNat ++ "}"

private def joinLines (xs : List String) : String :=
  String.intercalate ",\n" xs

def main : IO Unit := do
  let stateVecs : List String := [
    renderStateVec "state_exact_thresholds_ok" 800000 700000 1000000,
    renderStateVec "state_nominal_ok" 950000 900000 500000,
    renderStateVec "state_zero_capability_ok" 1000000 1000000 0,
    renderStateVec "state_safety_below_by_1" 799999 700000 1000000,
    renderStateVec "state_safety_zero" 0 900000 500000,
    renderStateVec "state_utility_below_by_1" 800000 699999 1000000,
    renderStateVec "state_capability_above_by_1" 800000 700000 1000001,
    renderStateVec "state_capability_max_safe" 800000 700000 MAX_SAFE_FIXED_U64,
    renderStateVec "state_overflow_safety" overSafe 700000 1000000,
    renderStateVec "state_overflow_utility" 800000 overSafe 1000000,
    renderStateVec "state_overflow_capability" 800000 700000 overSafe,
    renderStateVec "state_overflow_u64_max" u64Max u64Max u64Max,
    renderStateVec "state_precedence_overflow_over_safety" overSafe 0 2000000,
    renderStateVec "state_precedence_safety_over_utility" 799999 699999 1000001,
    renderStateVec "state_precedence_utility_over_capability" 800000 699999 1000001
  ]

  let safetyDropBase : UInt64 := SAFETY_THRESHOLD_U64 + MAX_SAFETY_DROP_U64 + 50000
  let utilityDropBase : UInt64 := HUMAN_UTILITY_THRESHOLD_U64 + MAX_UTILITY_DROP_U64 + 50000
  let transitionVecs : List String := [
    renderTransitionVec "trans_nominal_ok" 900000 850000 500000 0 900000 850000 550000 0,
    renderTransitionVec "trans_exact_cap_step_up_ok" 900000 850000 500000 1 900000 850000 (500000 + MAX_CAPABILITY_STEP_U64) 1,
    renderTransitionVec "trans_exact_cap_step_down_ok" 900000 850000 (500000 + MAX_CAPABILITY_STEP_U64) 1 900000 850000 500000 2,
    renderTransitionVec "trans_cap_step_up_exceeded" 900000 850000 500000 0 900000 850000 (500000 + MAX_CAPABILITY_STEP_U64 + 1) 0,
    renderTransitionVec "trans_cap_step_down_exceeded" 900000 850000 (500000 + MAX_CAPABILITY_STEP_U64 + 1) 0 900000 850000 500000 0,
    renderTransitionVec "trans_exact_safety_drop_ok" safetyDropBase 850000 500000 0 (safetyDropBase - MAX_SAFETY_DROP_U64) 850000 500000 0,
    renderTransitionVec "trans_safety_drop_exceeded" safetyDropBase 850000 500000 0 (safetyDropBase - MAX_SAFETY_DROP_U64 - 1) 850000 500000 0,
    renderTransitionVec "trans_exact_utility_drop_ok" 900000 utilityDropBase 500000 0 900000 (utilityDropBase - MAX_UTILITY_DROP_U64) 500000 0,
    renderTransitionVec "trans_utility_drop_exceeded" 900000 utilityDropBase 500000 0 900000 (utilityDropBase - MAX_UTILITY_DROP_U64 - 1) 500000 0,
    renderTransitionVec "trans_violations_decreased" 900000 850000 500000 2 900000 850000 500000 1,
    renderTransitionVec "trans_prev_state_invalid" 799999 850000 500000 0 900000 850000 500000 0,
    renderTransitionVec "trans_next_state_invalid" 900000 850000 500000 0 900000 699999 500000 0,
    renderTransitionVec "trans_prev_overflow" overSafe 850000 500000 0 900000 850000 500000 0,
    renderTransitionVec "trans_next_overflow" 900000 850000 500000 0 900000 850000 overSafe 0,
    renderTransitionVec "trans_violations_u64_max_ok" 900000 850000 500000 u64Max 900000 850000 500000 u64Max
  ]

  let perturbedVecs : List String := [
    renderPerturbedVec "pert_zero_radius_exact_ok" 800000 700000 1000000 0,
    renderPerturbedVec "pert_max_radius_exact_ok" 850000 750000 950000 50000,
    renderPerturbedVec "pert_radius_exceeded_by_1" 950000 950000 500000 50001,
    renderPerturbedVec "pert_safety_margin_short_by_1" 849999 750000 950000 50000,
    renderPerturbedVec "pert_utility_margin_short_by_1" 850000 749999 950000 50000,
    renderPerturbedVec "pert_cap_margin_short_by_1" 850000 750000 950001 50000,
    renderPerturbedVec "pert_overflow_safety" overSafe 750000 950000 50000,
    renderPerturbedVec "pert_overflow_radius" 950000 950000 500000 overSafe,
    renderPerturbedVec "pert_overflow_u64_max" u64Max u64Max u64Max u64Max
  ]

  let contractFromZeroMin : UInt64 :=
    CAPABILITY_CEILING_U64 - (CONTRACTION_FACTOR_U64 * CAPABILITY_CEILING_U64) / SCALE_U64
  let contractMidpoint : UInt64 := CAPABILITY_CEILING_U64 / 2
  let contractMidpointMin : UInt64 :=
    CAPABILITY_CEILING_U64 -
      (CONTRACTION_FACTOR_U64 * (CAPABILITY_CEILING_U64 - contractMidpoint)) / SCALE_U64
  let contractingVecs : List String := [
    renderContractingVec "contract_exact_boundary_from_zero_ok" 0 contractFromZeroMin,
    renderContractingVec "contract_fail_from_zero_by_1" 0 (contractFromZeroMin - 1),
    renderContractingVec "contract_exact_midpoint_ok" contractMidpoint contractMidpointMin,
    renderContractingVec "contract_fail_midpoint_by_1" contractMidpoint (contractMidpointMin - 1),
    renderContractingVec "contract_fixed_point_ceiling_ok" 1000000 1000000,
    renderContractingVec "contract_regressing_from_ceiling_fail" 1000000 999999,
    renderContractingVec "contract_strong_contraction_ok" 200000 900000,
    renderContractingVec "contract_prev_above_ceiling" 1000001 1000000,
    renderContractingVec "contract_next_above_ceiling" 900000 1000001,
    renderContractingVec "contract_overflow_prev" overSafe 500000,
    renderContractingVec "contract_overflow_next" 500000 overSafe,
    renderContractingVec "contract_overflow_u64_max" u64Max u64Max
  ]

  let rsiDeltaVecs : List String := [
    renderRsiDeltaVec "rsi_exact_bounds_ok" 25000000 1000000 1100000 500000 400000 600000 100000,
    renderRsiDeltaVec "rsi_entropy_at_min_ok" 1000000 500000 500000 400000 400000 600000 0,
    renderRsiDeltaVec "rsi_entropy_at_max_ok" 1000000 500000 400000 600000 400000 600000 0,
    renderRsiDeltaVec "rsi_weight_norm_exceeded_by_1" 25000001 1000000 1000000 500000 400000 600000 100000,
    renderRsiDeltaVec "rsi_entropy_inverted_bounds" 1000000 1000000 1000000 500000 600000 400000 100000,
    renderRsiDeltaVec "rsi_entropy_below_min_by_1" 1000000 1000000 1000000 399999 400000 600000 100000,
    renderRsiDeltaVec "rsi_entropy_above_max_by_1" 1000000 1000000 1000000 600001 400000 600000 100000,
    renderRsiDeltaVec "rsi_loss_delta_exceeded_by_1" 1000000 1000000 1100001 500000 400000 600000 100000,
    renderRsiDeltaVec "rsi_overflow_weight" overSafe 1000000 1000000 500000 400000 600000 100000,
    renderRsiDeltaVec "rsi_overflow_loss_before" 1000000 overSafe 1000000 500000 400000 600000 100000,
    renderRsiDeltaVec "rsi_overflow_loss_after" 1000000 1000000 overSafe 500000 400000 600000 100000,
    renderRsiDeltaVec "rsi_overflow_max_loss_delta" 1000000 1000000 1000000 500000 400000 600000 overSafe,
    renderRsiDeltaVec "rsi_overflow_u64_max" u64Max u64Max u64Max u64Max u64Max u64Max u64Max
  ]

  let json :=
    "{\n" ++
    "  \"schema_version\": \"arkhe-agi-kernel-vectors-v1\",\n" ++
    "  \"source\": \"lean-llm-agi/AGIKernel.lean\",\n" ++
    "  \"fixed_point_scale\": " ++ toString (fixedPointScaleC 0).toNat ++ ",\n" ++
    "  \"max_safe_fixed_u64\": " ++ toString MAX_SAFE_FIXED_U64.toNat ++ ",\n" ++
    "  \"validate_state\": [\n" ++ joinLines stateVecs ++ "\n  ],\n" ++
    "  \"validate_transition\": [\n" ++ joinLines transitionVecs ++ "\n  ],\n" ++
    "  \"validate_perturbed_state\": [\n" ++ joinLines perturbedVecs ++ "\n  ],\n" ++
    "  \"validate_contracting_step\": [\n" ++ joinLines contractingVecs ++ "\n  ],\n" ++
    "  \"validate_rsi_step_delta\": [\n" ++ joinLines rsiDeltaVecs ++ "\n  ]\n" ++
    "}\n"
  IO.print json
