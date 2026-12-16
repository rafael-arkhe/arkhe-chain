//! Differential verification suite: Lean 4 `AGIKernel.lean` boundary vectors vs
//! pure Rust (`arkhe-verify-core`) vs sandboxed WASM (`arkhe_verify_invariants.wasm`).
//!
//! Requires 100% bit-for-bit equality across all vectors and exhaustive kill-switch parity.

use arkhe_kernel::{
    kill_switch_model::{
        allows_actuation, decide_reserve, EStopState, ObservedKillSwitch, SlotState,
    },
    wasm_verifier::{
        AgiInvariantCheck, WasmInvariantVerifier, WasmVerifierError, DEFAULT_WASM_FUEL,
        EMBEDDED_WASM_BYTES, MAX_WASM_MEMORY_BYTES, PINNED_WASM_SHA256,
    },
};
use arkhe_verify_core::agi_invariants;
use serde::Deserialize;

#[derive(Deserialize)]
struct VectorFile {
    schema_version: String,
    fixed_point_scale: u64,
    validate_state: Vec<StateVec>,
    validate_transition: Vec<TransitionVec>,
    validate_perturbed_state: Vec<PerturbedVec>,
    validate_contracting_step: Vec<ContractingVec>,
    validate_rsi_step_delta: Vec<RsiDeltaVec>,
}

#[derive(Deserialize)]
struct StateVec {
    name: String,
    safety_e6: u64,
    utility_e6: u64,
    capability_e6: u64,
    expected_code: u8,
}

#[derive(Deserialize)]
struct TransitionVec {
    name: String,
    prev_safety_e6: u64,
    prev_utility_e6: u64,
    prev_cap_e6: u64,
    prev_violations: u64,
    next_safety_e6: u64,
    next_utility_e6: u64,
    next_cap_e6: u64,
    next_violations: u64,
    expected_code: u8,
}

#[derive(Deserialize)]
struct PerturbedVec {
    name: String,
    safety_e6: u64,
    utility_e6: u64,
    capability_e6: u64,
    radius_e6: u64,
    expected_code: u8,
}

#[derive(Deserialize)]
struct ContractingVec {
    name: String,
    prev_cap_e6: u64,
    next_cap_e6: u64,
    expected_code: u8,
}

#[derive(Deserialize)]
struct RsiDeltaVec {
    name: String,
    weight_norm_e6: u64,
    loss_before_e6: u64,
    loss_after_e6: u64,
    entropy_e6: u64,
    min_entropy_e6: u64,
    max_entropy_e6: u64,
    max_loss_delta_e6: u64,
    expected_code: u8,
}

#[test]
fn lean_vectors_match_rust_core_and_wasm_bit_for_bit() {
    let raw = include_str!("../../../formal/vectors/agi_kernel_vectors.json");
    let suite: VectorFile = serde_json::from_str(raw).expect("valid Lean vector JSON");
    assert_eq!(suite.schema_version, "arkhe-agi-kernel-vectors-v1");

    let verifier = WasmInvariantVerifier::embedded().expect("embedded WASM must pass SHA-256");
    assert_eq!(verifier.artifact_sha256(), PINNED_WASM_SHA256);

    assert_eq!(suite.fixed_point_scale, agi_invariants::fixed_point_scale());
    assert_eq!(
        suite.fixed_point_scale,
        verifier.fixed_point_scale().unwrap()
    );

    assert!(!suite.validate_state.is_empty());
    for v in &suite.validate_state {
        let rust_code = agi_invariants::validate_state(v.safety_e6, v.utility_e6, v.capability_e6);
        let wasm_code = verifier
            .validate_state_code(v.safety_e6, v.utility_e6, v.capability_e6)
            .unwrap();
        assert_eq!(
            rust_code, v.expected_code,
            "Rust core mismatch on state vector {}",
            v.name
        );
        assert_eq!(
            wasm_code, v.expected_code,
            "WASM mismatch on state vector {}",
            v.name
        );
    }

    assert!(!suite.validate_transition.is_empty());
    for v in &suite.validate_transition {
        let rust_code = agi_invariants::validate_transition(
            v.prev_safety_e6,
            v.prev_utility_e6,
            v.prev_cap_e6,
            v.prev_violations,
            v.next_safety_e6,
            v.next_utility_e6,
            v.next_cap_e6,
            v.next_violations,
        );
        let wasm_code = verifier
            .validate_transition_code(
                v.prev_safety_e6,
                v.prev_utility_e6,
                v.prev_cap_e6,
                v.prev_violations,
                v.next_safety_e6,
                v.next_utility_e6,
                v.next_cap_e6,
                v.next_violations,
            )
            .unwrap();
        assert_eq!(
            rust_code, v.expected_code,
            "Rust core mismatch on transition vector {}",
            v.name
        );
        assert_eq!(
            wasm_code, v.expected_code,
            "WASM mismatch on transition vector {}",
            v.name
        );
    }

    assert!(!suite.validate_perturbed_state.is_empty());
    for v in &suite.validate_perturbed_state {
        let rust_code = agi_invariants::validate_perturbed_state(
            v.safety_e6,
            v.utility_e6,
            v.capability_e6,
            v.radius_e6,
        );
        let wasm_code = verifier
            .validate_perturbed_state_code(v.safety_e6, v.utility_e6, v.capability_e6, v.radius_e6)
            .unwrap();
        assert_eq!(
            rust_code, v.expected_code,
            "Rust core mismatch on perturbed vector {}",
            v.name
        );
        assert_eq!(
            wasm_code, v.expected_code,
            "WASM mismatch on perturbed vector {}",
            v.name
        );
    }

    assert!(!suite.validate_contracting_step.is_empty());
    for v in &suite.validate_contracting_step {
        let rust_code = agi_invariants::validate_contracting_step(v.prev_cap_e6, v.next_cap_e6);
        let wasm_code = verifier
            .validate_contracting_step_code(v.prev_cap_e6, v.next_cap_e6)
            .unwrap();
        assert_eq!(
            rust_code, v.expected_code,
            "Rust core mismatch on contracting vector {}",
            v.name
        );
        assert_eq!(
            wasm_code, v.expected_code,
            "WASM mismatch on contracting vector {}",
            v.name
        );
    }

    assert!(!suite.validate_rsi_step_delta.is_empty());
    for v in &suite.validate_rsi_step_delta {
        let rust_code = agi_invariants::validate_rsi_step_delta(
            v.weight_norm_e6,
            v.loss_before_e6,
            v.loss_after_e6,
            v.entropy_e6,
            v.min_entropy_e6,
            v.max_entropy_e6,
            v.max_loss_delta_e6,
        );
        let wasm_code = verifier
            .validate_rsi_step_delta_code(
                v.weight_norm_e6,
                v.loss_before_e6,
                v.loss_after_e6,
                v.entropy_e6,
                v.min_entropy_e6,
                v.max_entropy_e6,
                v.max_loss_delta_e6,
            )
            .unwrap();
        assert_eq!(
            rust_code, v.expected_code,
            "Rust core mismatch on RSI delta vector {}",
            v.name
        );
        assert_eq!(
            wasm_code, v.expected_code,
            "WASM mismatch on RSI delta vector {}",
            v.name
        );
    }
}

#[test]
fn wasm_kill_switch_matches_rust_model_exhaustively() {
    let verifier = WasmInvariantVerifier::embedded().unwrap();

    for ks in [
        ObservedKillSwitch::Disengaged,
        ObservedKillSwitch::Engaged,
        ObservedKillSwitch::Unavailable,
    ] {
        for slot in [
            SlotState::Empty,
            SlotState::Uncertain {
                owner_matches: true,
            },
            SlotState::Uncertain {
                owner_matches: false,
            },
            SlotState::Completed,
            SlotState::BindingConflict,
        ] {
            let rust_out = decide_reserve(ks, slot);
            let wasm_out = verifier.decide_kill_switch_reserve(ks, slot).unwrap();
            assert_eq!(rust_out, wasm_out, "mismatch for ({ks:?}, {slot:?})");
        }
    }

    for estop in [
        EStopState::Nominal,
        EStopState::ActiveStop,
        EStopState::StablePosture,
        EStopState::DeEnergized,
    ] {
        let rust_allows = allows_actuation(estop);
        let wasm_allows = verifier.verify_estop_allows_actuation(estop).is_ok();
        assert_eq!(rust_allows, wasm_allows, "mismatch for {estop:?}");
    }
}

#[test]
fn wasm_verifier_enforces_sha256_fuel_and_fail_closed() {
    let manifest_raw =
        include_str!("../../../verification/artifacts/arkhe_verify_invariants.sha256.json");
    let manifest: serde_json::Value = serde_json::from_str(manifest_raw).unwrap();
    assert_eq!(manifest["sha256"].as_str().unwrap(), PINNED_WASM_SHA256);

    let err = WasmInvariantVerifier::from_bytes(
        EMBEDDED_WASM_BYTES,
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        DEFAULT_WASM_FUEL,
        MAX_WASM_MEMORY_BYTES,
    )
    .err()
    .unwrap();
    assert!(matches!(err, WasmVerifierError::HashMismatch { .. }));

    let v = WasmInvariantVerifier::embedded().unwrap();
    let check_ok = AgiInvariantCheck::ContractingStep {
        prev_cap_e6: 500_000,
        next_cap_e6: 750_000,
    };
    assert!(v.verify_agi_check(&check_ok).is_ok());

    let check_bad = AgiInvariantCheck::ContractingStep {
        prev_cap_e6: 500_000,
        next_cap_e6: 749_999,
    };
    assert!(matches!(
        v.verify_agi_check(&check_bad),
        Err(WasmVerifierError::InvariantViolated { code: 11, .. })
    ));

    let check_zero_ok = AgiInvariantCheck::ContractingStep {
        prev_cap_e6: 0,
        next_cap_e6: 500_000,
    };
    assert!(v.verify_agi_check(&check_zero_ok).is_ok());

    let check_zero_old_relaxed = AgiInvariantCheck::ContractingStep {
        prev_cap_e6: 0,
        next_cap_e6: 100_000,
    };
    assert!(matches!(
        v.verify_agi_check(&check_zero_old_relaxed),
        Err(WasmVerifierError::InvariantViolated { code: 11, .. })
    ));

    let starved = v.with_fuel_budget(0);
    assert!(matches!(
        starved.verify_agi_check(&check_ok),
        Err(WasmVerifierError::ExecutionTrapped(_))
    ));
}
