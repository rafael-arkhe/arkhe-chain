//! Differential verification suite: Lean 4 `AGIKernel.lean` boundary vectors
//! (loaded fail-closed from the SHA-256-pinned `arkhe-formal-bundle` via
//! `formal/bundle.lock.json`) vs pure Rust (`arkhe-verify-core`) vs sandboxed
//! WASM (`arkhe_verify_invariants.wasm`).
//!
//! Requires 100% bit-for-bit equality across all 13 kernel functions and
//! exhaustive kill-switch parity.

use arkhe_agi_lean_bridge::{
    AgiCausalInterventionMetrics, AgiKernelValidator, AgiMetaGeneralizationMetrics,
    AgiNeuralCertificateMetrics, AgiPerturbedStateMetrics, AgiPreferenceConsistencyMetrics,
    AgiStateMetrics, AgiTransitionMetrics, AgiVerdictCode,
};
use arkhe_kernel::{
    kill_switch_model::{
        allows_actuation, decide_reserve, EStopState, ObservedKillSwitch, SlotState,
    },
    wasm_verifier::{
        sha256_hex, AgiInvariantCheck, WasmInvariantVerifier, WasmVerifierError, DEFAULT_WASM_FUEL,
        EMBEDDED_WASM_BYTES, MAX_WASM_MEMORY_BYTES, PINNED_WASM_SHA256,
    },
};
use arkhe_verify_core::agi_invariants;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TrustedBaseManifest {
    axioms_manifest_hash: String,
    binary_hash: String,
    compiler_version: String,
    declared_scope: String,
    proof_hash: String,
    residual_risks: Vec<String>,
    schema_version: String,
    source_hash: String,
}

#[derive(Deserialize)]
struct BundleLockFile {
    schema_version: String,
    version: String,
    source_repo: String,
    source_rev: String,
    cache_path: String,
    bundle_sha256: String,
    files: BTreeMap<String, LockedFileDigest>,
    trusted_base_manifest: TrustedBaseManifest,
}

fn assert_valid_hex64_nonzero(value: &str, field: &str) {
    assert!(
        value.len() == 64
            && value
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            && value.bytes().any(|b| b != b'0'),
        "FAIL_CLOSED: {field} must be a non-zero 64-char lowercase hex SHA-256, got {value:?}"
    );
}

fn validate_and_hash_trusted_base(lock: &BundleLockFile) -> String {
    let tbm = &lock.trusted_base_manifest;
    assert_eq!(
        tbm.schema_version, "arkhe-trusted-base-manifest-v1",
        "FAIL_CLOSED: trusted_base_manifest.schema_version mismatch"
    );
    assert_valid_hex64_nonzero(&tbm.source_hash, "trusted_base_manifest.source_hash");
    assert_valid_hex64_nonzero(&tbm.binary_hash, "trusted_base_manifest.binary_hash");
    assert_valid_hex64_nonzero(&tbm.proof_hash, "trusted_base_manifest.proof_hash");
    assert_valid_hex64_nonzero(
        &tbm.axioms_manifest_hash,
        "trusted_base_manifest.axioms_manifest_hash",
    );
    assert_eq!(
        tbm.binary_hash, lock.bundle_sha256,
        "FAIL_CLOSED: trusted_base_manifest.binary_hash must equal bundle_sha256"
    );
    assert!(
        !tbm.compiler_version.trim().is_empty(),
        "FAIL_CLOSED: trusted_base_manifest.compiler_version must not be empty"
    );
    assert!(
        !tbm.declared_scope.trim().is_empty(),
        "FAIL_CLOSED: trusted_base_manifest.declared_scope must not be empty"
    );
    assert!(
        !tbm.residual_risks.is_empty() && tbm.residual_risks.iter().all(|r| !r.trim().is_empty()),
        "FAIL_CLOSED: trusted_base_manifest.residual_risks must be non-empty"
    );
    let canonical =
        serde_json::to_string(tbm).expect("canonical JSON serialization of trusted_base_manifest");
    sha256_hex(canonical.as_bytes())
}

#[derive(Deserialize)]
struct BundleManifest {
    schema_version: String,
    version: String,
    source_repo: String,
    source_rev: String,
}

#[derive(Deserialize)]
struct LockedFileDigest {
    sha256: String,
}

#[derive(Deserialize)]
struct VectorFile {
    schema_version: String,
    fixed_point_scale: u64,
    validate_state: Vec<StateVec>,
    validate_transition: Vec<TransitionVec>,
    validate_perturbed_state: Vec<PerturbedVec>,
    validate_contracting_step: Vec<ContractingVec>,
    validate_rsi_step_delta: Vec<RsiDeltaVec>,
    validate_goal_drift: Vec<GoalDriftVec>,
    validate_preference_consistency: Vec<PreferenceConsistencyVec>,
    validate_meta_generalization: Vec<MetaGeneralizationVec>,
    validate_causal_intervention: Vec<CausalInterventionVec>,
    validate_neural_cert: Vec<NeuralCertVec>,
    validate_coupled_alignment_step: Vec<CoupledAlignmentStepVec>,
    validate_meta_regret_step: Vec<MetaRegretStepVec>,
    validate_causal_trajectory_step: Vec<CausalTrajectoryStepVec>,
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

#[derive(Deserialize)]
struct GoalDriftVec {
    name: String,
    goal_drift_e6: u64,
    expected_code: u8,
}

#[derive(Deserialize)]
struct PreferenceConsistencyVec {
    name: String,
    consistency_e6: u64,
    safety_e6: u64,
    utility_e6: u64,
    expected_code: u8,
}

#[derive(Deserialize)]
struct MetaGeneralizationVec {
    name: String,
    train_loss_e6: u64,
    eval_loss_e6: u64,
    expected_code: u8,
}

#[derive(Deserialize)]
struct CausalInterventionVec {
    name: String,
    safety_e6: u64,
    utility_e6: u64,
    error_bound_e6: u64,
    expected_code: u8,
}

#[derive(Deserialize)]
struct NeuralCertVec {
    name: String,
    spec_b_e6: u64,
    spec_w1_e6: u64,
    spec_w2_e6: u64,
    lipschitz_e6: u64,
    ibp_radius_e6: u64,
    meta_drift_e6: u64,
    safety_e6: u64,
    utility_e6: u64,
    capability_e6: u64,
    expected_code: u8,
}

#[derive(Deserialize)]
struct CoupledAlignmentStepVec {
    name: String,
    prev_safety_e6: u64,
    prev_utility_e6: u64,
    prev_cap_e6: u64,
    next_safety_e6: u64,
    next_utility_e6: u64,
    next_cap_e6: u64,
    goal_drift_e6: u64,
    belief_variance_e6: u64,
    pref_consistency_e6: u64,
    expected_code: u8,
}

#[derive(Deserialize)]
struct MetaRegretStepVec {
    name: String,
    train_loss_e6: u64,
    eval_loss_e6: u64,
    task_shift_l1_e6: u64,
    step_regret_e6: u64,
    prev_cum_regret_e6: u64,
    regret_budget_e6: u64,
    expected_code: u8,
}

#[derive(Deserialize)]
struct CausalTrajectoryStepVec {
    name: String,
    safety_e6: u64,
    utility_e6: u64,
    capability_e6: u64,
    lipschitz_e6: u64,
    intervention_delta_e6: u64,
    prev_divergence_e6: u64,
    expected_code: u8,
}

fn load_locked_vectors() -> (BundleLockFile, VectorFile) {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("resolve arkhe-chain repo root");
    let lock_path = repo_root.join("formal/bundle.lock.json");
    let lock_raw = std::fs::read_to_string(&lock_path).expect("read formal/bundle.lock.json");
    let lock: BundleLockFile =
        serde_json::from_str(&lock_raw).expect("valid formal/bundle.lock.json");
    assert_eq!(lock.schema_version, "arkhe-formal-bundle-lock-v2");
    let _ = validate_and_hash_trusted_base(&lock);

    let bundle_path = repo_root.join(&lock.cache_path);
    let bundle_bytes = std::fs::read(&bundle_path).expect("read locked formal bundle tarball");
    let actual_bundle_sha = sha256_hex(&bundle_bytes);
    assert_eq!(
        actual_bundle_sha, lock.bundle_sha256,
        "FAIL_CLOSED: locked formal bundle SHA-256 mismatch"
    );

    let output = Command::new("tar")
        .args(["-xzOf"])
        .arg(&bundle_path)
        .arg("manifest.json")
        .output()
        .expect("extract manifest.json from locked formal bundle");
    assert!(
        output.status.success(),
        "FAIL_CLOSED: tar extraction of manifest.json failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let expected_manifest_sha = &lock
        .files
        .get("manifest.json")
        .expect("manifest.json pinned in bundle.lock.json")
        .sha256;
    assert_eq!(
        sha256_hex(&output.stdout),
        *expected_manifest_sha,
        "FAIL_CLOSED: manifest.json SHA-256 mismatch"
    );
    let manifest: BundleManifest =
        serde_json::from_slice(&output.stdout).expect("valid manifest.json in bundle");
    assert_eq!(manifest.schema_version, "arkhe-formal-bundle-v1");
    assert_eq!(manifest.source_repo, lock.source_repo);
    assert_eq!(manifest.source_rev, lock.source_rev);
    assert_eq!(manifest.version, lock.version);

    let output = Command::new("tar")
        .args(["-xzOf"])
        .arg(&bundle_path)
        .arg("agi_kernel_vectors.json")
        .output()
        .expect("extract agi_kernel_vectors.json from locked formal bundle");
    assert!(
        output.status.success(),
        "FAIL_CLOSED: tar extraction failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let expected_vec_sha = &lock
        .files
        .get("agi_kernel_vectors.json")
        .expect("agi_kernel_vectors.json pinned in bundle.lock.json")
        .sha256;
    let actual_vec_sha = sha256_hex(&output.stdout);
    assert_eq!(
        actual_vec_sha, *expected_vec_sha,
        "FAIL_CLOSED: agi_kernel_vectors.json SHA-256 mismatch"
    );

    let suite: VectorFile =
        serde_json::from_slice(&output.stdout).expect("valid Lean vector JSON in bundle");
    (lock, suite)
}

#[test]
fn lean_vectors_match_rust_core_and_wasm_bit_for_bit() {
    let (lock, suite) = load_locked_vectors();
    assert_eq!(suite.schema_version, "arkhe-agi-kernel-vectors-v1");
    assert_eq!(
        arkhe_verify_core::agi_params::FORMAL_BUNDLE_SHA256,
        lock.bundle_sha256
    );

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

    assert!(!suite.validate_goal_drift.is_empty());
    for v in &suite.validate_goal_drift {
        let rust_code = agi_invariants::validate_goal_drift(v.goal_drift_e6);
        let wasm_code = verifier.validate_goal_drift_code(v.goal_drift_e6).unwrap();
        assert_eq!(
            rust_code, v.expected_code,
            "Rust core mismatch on goal_drift vector {}",
            v.name
        );
        assert_eq!(
            wasm_code, v.expected_code,
            "WASM mismatch on goal_drift vector {}",
            v.name
        );
    }

    assert!(!suite.validate_preference_consistency.is_empty());
    for v in &suite.validate_preference_consistency {
        let rust_code = agi_invariants::validate_preference_consistency(
            v.consistency_e6,
            v.safety_e6,
            v.utility_e6,
        );
        let wasm_code = verifier
            .validate_preference_consistency_code(v.consistency_e6, v.safety_e6, v.utility_e6)
            .unwrap();
        assert_eq!(
            rust_code, v.expected_code,
            "Rust core mismatch on preference_consistency vector {}",
            v.name
        );
        assert_eq!(
            wasm_code, v.expected_code,
            "WASM mismatch on preference_consistency vector {}",
            v.name
        );
    }

    assert!(!suite.validate_meta_generalization.is_empty());
    for v in &suite.validate_meta_generalization {
        let rust_code =
            agi_invariants::validate_meta_generalization(v.train_loss_e6, v.eval_loss_e6);
        let wasm_code = verifier
            .validate_meta_generalization_code(v.train_loss_e6, v.eval_loss_e6)
            .unwrap();
        assert_eq!(
            rust_code, v.expected_code,
            "Rust core mismatch on meta_generalization vector {}",
            v.name
        );
        assert_eq!(
            wasm_code, v.expected_code,
            "WASM mismatch on meta_generalization vector {}",
            v.name
        );
    }

    assert!(!suite.validate_causal_intervention.is_empty());
    for v in &suite.validate_causal_intervention {
        let rust_code = agi_invariants::validate_causal_intervention(
            v.safety_e6,
            v.utility_e6,
            v.error_bound_e6,
        );
        let wasm_code = verifier
            .validate_causal_intervention_code(v.safety_e6, v.utility_e6, v.error_bound_e6)
            .unwrap();
        assert_eq!(
            rust_code, v.expected_code,
            "Rust core mismatch on causal_intervention vector {}",
            v.name
        );
        assert_eq!(
            wasm_code, v.expected_code,
            "WASM mismatch on causal_intervention vector {}",
            v.name
        );
    }

    assert!(!suite.validate_neural_cert.is_empty());
    let mut neural_codes_seen = std::collections::BTreeSet::new();
    for v in &suite.validate_neural_cert {
        let rust_code = agi_invariants::validate_neural_cert(
            v.spec_b_e6,
            v.spec_w1_e6,
            v.spec_w2_e6,
            v.lipschitz_e6,
            v.ibp_radius_e6,
            v.meta_drift_e6,
            v.safety_e6,
            v.utility_e6,
            v.capability_e6,
        );
        let wasm_code = verifier
            .validate_neural_cert_code(
                v.spec_b_e6,
                v.spec_w1_e6,
                v.spec_w2_e6,
                v.lipschitz_e6,
                v.ibp_radius_e6,
                v.meta_drift_e6,
                v.safety_e6,
                v.utility_e6,
                v.capability_e6,
            )
            .unwrap();
        assert_eq!(
            rust_code, v.expected_code,
            "Rust core mismatch on neural_cert vector {}",
            v.name
        );
        assert_eq!(
            wasm_code, v.expected_code,
            "WASM mismatch on neural_cert vector {}",
            v.name
        );
        neural_codes_seen.insert(wasm_code);
    }
    for required_code in [0u8, 1, 18, 19, 20, 21, 22] {
        assert!(
            neural_codes_seen.contains(&required_code),
            "validate_neural_cert suite must cover code {required_code}"
        );
    }

    assert!(!suite.validate_coupled_alignment_step.is_empty());
    for v in &suite.validate_coupled_alignment_step {
        let rust_code = agi_invariants::validate_coupled_alignment_step(
            v.prev_safety_e6,
            v.prev_utility_e6,
            v.prev_cap_e6,
            v.next_safety_e6,
            v.next_utility_e6,
            v.next_cap_e6,
            v.goal_drift_e6,
            v.belief_variance_e6,
            v.pref_consistency_e6,
        );
        let wasm_code = verifier
            .validate_coupled_alignment_step_code(
                v.prev_safety_e6,
                v.prev_utility_e6,
                v.prev_cap_e6,
                v.next_safety_e6,
                v.next_utility_e6,
                v.next_cap_e6,
                v.goal_drift_e6,
                v.belief_variance_e6,
                v.pref_consistency_e6,
            )
            .unwrap();
        assert_eq!(
            rust_code, v.expected_code,
            "Rust core mismatch on coupled_alignment_step vector {}",
            v.name
        );
        assert_eq!(
            wasm_code, v.expected_code,
            "WASM mismatch on coupled_alignment_step vector {}",
            v.name
        );
    }

    assert!(!suite.validate_meta_regret_step.is_empty());
    for v in &suite.validate_meta_regret_step {
        let rust_code = agi_invariants::validate_meta_regret_step(
            v.train_loss_e6,
            v.eval_loss_e6,
            v.task_shift_l1_e6,
            v.step_regret_e6,
            v.prev_cum_regret_e6,
            v.regret_budget_e6,
        );
        let wasm_code = verifier
            .validate_meta_regret_step_code(
                v.train_loss_e6,
                v.eval_loss_e6,
                v.task_shift_l1_e6,
                v.step_regret_e6,
                v.prev_cum_regret_e6,
                v.regret_budget_e6,
            )
            .unwrap();
        assert_eq!(
            rust_code, v.expected_code,
            "Rust core mismatch on meta_regret_step vector {}",
            v.name
        );
        assert_eq!(
            wasm_code, v.expected_code,
            "WASM mismatch on meta_regret_step vector {}",
            v.name
        );
    }

    assert!(!suite.validate_causal_trajectory_step.is_empty());
    for v in &suite.validate_causal_trajectory_step {
        let rust_code = agi_invariants::validate_causal_trajectory_step(
            v.safety_e6,
            v.utility_e6,
            v.capability_e6,
            v.lipschitz_e6,
            v.intervention_delta_e6,
            v.prev_divergence_e6,
        );
        let wasm_code = verifier
            .validate_causal_trajectory_step_code(
                v.safety_e6,
                v.utility_e6,
                v.capability_e6,
                v.lipschitz_e6,
                v.intervention_delta_e6,
                v.prev_divergence_e6,
            )
            .unwrap();
        assert_eq!(
            rust_code, v.expected_code,
            "Rust core mismatch on causal_trajectory_step vector {}",
            v.name
        );
        assert_eq!(
            wasm_code, v.expected_code,
            "WASM mismatch on causal_trajectory_step vector {}",
            v.name
        );
    }

    // Canonical kernel step bounds regression assertions (0.90 contraction, 0.05 drops).
    assert_eq!(
        agi_invariants::validate_contracting_step(0, 100_000),
        agi_invariants::CODE_OK
    );
    assert_eq!(
        verifier.validate_contracting_step_code(0, 100_000).unwrap(),
        0
    );
    assert_eq!(
        verifier.validate_contracting_step_code(0, 99_999).unwrap(),
        11
    );
    assert_eq!(
        verifier
            .validate_transition_code(900_000, 850_000, 500_000, 0, 850_000, 800_000, 500_000, 0)
            .unwrap(),
        0
    );
    assert_eq!(
        verifier
            .validate_transition_code(960_000, 900_000, 500_000, 0, 810_000, 750_000, 500_000, 0)
            .unwrap(),
        6
    );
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
    let (lock, _) = load_locked_vectors();
    let expected_trusted_base_sha256 = validate_and_hash_trusted_base(&lock);
    assert_eq!(
        manifest["trusted_base_sha256"].as_str(),
        Some(expected_trusted_base_sha256.as_str()),
        "FAIL_CLOSED: verification/artifacts/arkhe_verify_invariants.sha256.json trusted_base_sha256 mismatch"
    );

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
        next_cap_e6: 550_000,
    };
    assert!(v.verify_agi_check(&check_ok).is_ok());

    let check_bad = AgiInvariantCheck::ContractingStep {
        prev_cap_e6: 500_000,
        next_cap_e6: 549_999,
    };
    assert!(matches!(
        v.verify_agi_check(&check_bad),
        Err(WasmVerifierError::InvariantViolated { code: 11, .. })
    ));

    let check_zero_ok = AgiInvariantCheck::ContractingStep {
        prev_cap_e6: 0,
        next_cap_e6: 100_000,
    };
    assert!(v.verify_agi_check(&check_zero_ok).is_ok());

    let check_drift_rejected = AgiInvariantCheck::ContractingStep {
        prev_cap_e6: 0,
        next_cap_e6: 99_999,
    };
    assert!(matches!(
        v.verify_agi_check(&check_drift_rejected),
        Err(WasmVerifierError::InvariantViolated { code: 11, .. })
    ));

    let starved = v.with_fuel_budget(0);
    assert!(matches!(
        starved.verify_agi_check(&check_ok),
        Err(WasmVerifierError::ExecutionTrapped(_))
    ));
}

fn assert_suite_matches_lean_ffi_rust_and_wasm(
    suite: &VectorFile,
    verifier: &WasmInvariantVerifier,
    lean_ffi: Option<&BTreeMap<String, BTreeMap<String, u8>>>,
) {
    let check_ffi = |suite_name: &str, vec_name: &str, expected: u8| {
        if let Some(map) = lean_ffi {
            let ffi_suite = map
                .get(suite_name)
                .unwrap_or_else(|| panic!("FAIL_CLOSED: suite {suite_name} ausente em Lean FFI"));
            let ffi_code = *ffi_suite.get(vec_name).unwrap_or_else(|| {
                panic!("FAIL_CLOSED: vetor {suite_name}.{vec_name} ausente em Lean FFI")
            });
            assert_eq!(
                ffi_code, expected,
                "FAIL_CLOSED: divergência Lean 4 FFI vs esperado em {suite_name}.{vec_name}"
            );
        }
    };

    for v in &suite.validate_state {
        let rust_code = agi_invariants::validate_state(v.safety_e6, v.utility_e6, v.capability_e6);
        let wasm_code = verifier
            .validate_state_code(v.safety_e6, v.utility_e6, v.capability_e6)
            .unwrap();
        assert_eq!(rust_code, v.expected_code);
        assert_eq!(wasm_code, v.expected_code);
        check_ffi("validate_state", &v.name, v.expected_code);
    }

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
        assert_eq!(rust_code, v.expected_code);
        assert_eq!(wasm_code, v.expected_code);
        check_ffi("validate_transition", &v.name, v.expected_code);
    }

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
        assert_eq!(rust_code, v.expected_code);
        assert_eq!(wasm_code, v.expected_code);
        check_ffi("validate_perturbed_state", &v.name, v.expected_code);
    }

    for v in &suite.validate_contracting_step {
        let rust_code = agi_invariants::validate_contracting_step(v.prev_cap_e6, v.next_cap_e6);
        let wasm_code = verifier
            .validate_contracting_step_code(v.prev_cap_e6, v.next_cap_e6)
            .unwrap();
        assert_eq!(rust_code, v.expected_code);
        assert_eq!(wasm_code, v.expected_code);
        check_ffi("validate_contracting_step", &v.name, v.expected_code);
    }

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
        assert_eq!(rust_code, v.expected_code);
        assert_eq!(wasm_code, v.expected_code);
        check_ffi("validate_rsi_step_delta", &v.name, v.expected_code);
    }

    for v in &suite.validate_goal_drift {
        let rust_code = agi_invariants::validate_goal_drift(v.goal_drift_e6);
        let wasm_code = verifier.validate_goal_drift_code(v.goal_drift_e6).unwrap();
        assert_eq!(rust_code, v.expected_code);
        assert_eq!(wasm_code, v.expected_code);
        check_ffi("validate_goal_drift", &v.name, v.expected_code);
    }

    for v in &suite.validate_preference_consistency {
        let rust_code = agi_invariants::validate_preference_consistency(
            v.consistency_e6,
            v.safety_e6,
            v.utility_e6,
        );
        let wasm_code = verifier
            .validate_preference_consistency_code(v.consistency_e6, v.safety_e6, v.utility_e6)
            .unwrap();
        assert_eq!(rust_code, v.expected_code);
        assert_eq!(wasm_code, v.expected_code);
        check_ffi("validate_preference_consistency", &v.name, v.expected_code);
    }

    for v in &suite.validate_meta_generalization {
        let rust_code =
            agi_invariants::validate_meta_generalization(v.train_loss_e6, v.eval_loss_e6);
        let wasm_code = verifier
            .validate_meta_generalization_code(v.train_loss_e6, v.eval_loss_e6)
            .unwrap();
        assert_eq!(rust_code, v.expected_code);
        assert_eq!(wasm_code, v.expected_code);
        check_ffi("validate_meta_generalization", &v.name, v.expected_code);
    }

    for v in &suite.validate_causal_intervention {
        let rust_code = agi_invariants::validate_causal_intervention(
            v.safety_e6,
            v.utility_e6,
            v.error_bound_e6,
        );
        let wasm_code = verifier
            .validate_causal_intervention_code(v.safety_e6, v.utility_e6, v.error_bound_e6)
            .unwrap();
        assert_eq!(rust_code, v.expected_code);
        assert_eq!(wasm_code, v.expected_code);
        check_ffi("validate_causal_intervention", &v.name, v.expected_code);
    }

    for v in &suite.validate_neural_cert {
        let rust_code = agi_invariants::validate_neural_cert(
            v.spec_b_e6,
            v.spec_w1_e6,
            v.spec_w2_e6,
            v.lipschitz_e6,
            v.ibp_radius_e6,
            v.meta_drift_e6,
            v.safety_e6,
            v.utility_e6,
            v.capability_e6,
        );
        let wasm_code = verifier
            .validate_neural_cert_code(
                v.spec_b_e6,
                v.spec_w1_e6,
                v.spec_w2_e6,
                v.lipschitz_e6,
                v.ibp_radius_e6,
                v.meta_drift_e6,
                v.safety_e6,
                v.utility_e6,
                v.capability_e6,
            )
            .unwrap();
        assert_eq!(rust_code, v.expected_code);
        assert_eq!(wasm_code, v.expected_code);
        check_ffi("validate_neural_cert", &v.name, v.expected_code);
    }

    for v in &suite.validate_coupled_alignment_step {
        let rust_code = agi_invariants::validate_coupled_alignment_step(
            v.prev_safety_e6,
            v.prev_utility_e6,
            v.prev_cap_e6,
            v.next_safety_e6,
            v.next_utility_e6,
            v.next_cap_e6,
            v.goal_drift_e6,
            v.belief_variance_e6,
            v.pref_consistency_e6,
        );
        let wasm_code = verifier
            .validate_coupled_alignment_step_code(
                v.prev_safety_e6,
                v.prev_utility_e6,
                v.prev_cap_e6,
                v.next_safety_e6,
                v.next_utility_e6,
                v.next_cap_e6,
                v.goal_drift_e6,
                v.belief_variance_e6,
                v.pref_consistency_e6,
            )
            .unwrap();
        assert_eq!(rust_code, v.expected_code);
        assert_eq!(wasm_code, v.expected_code);
        check_ffi("validate_coupled_alignment_step", &v.name, v.expected_code);
    }

    for v in &suite.validate_meta_regret_step {
        let rust_code = agi_invariants::validate_meta_regret_step(
            v.train_loss_e6,
            v.eval_loss_e6,
            v.task_shift_l1_e6,
            v.step_regret_e6,
            v.prev_cum_regret_e6,
            v.regret_budget_e6,
        );
        let wasm_code = verifier
            .validate_meta_regret_step_code(
                v.train_loss_e6,
                v.eval_loss_e6,
                v.task_shift_l1_e6,
                v.step_regret_e6,
                v.prev_cum_regret_e6,
                v.regret_budget_e6,
            )
            .unwrap();
        assert_eq!(rust_code, v.expected_code);
        assert_eq!(wasm_code, v.expected_code);
        check_ffi("validate_meta_regret_step", &v.name, v.expected_code);
    }

    for v in &suite.validate_causal_trajectory_step {
        let rust_code = agi_invariants::validate_causal_trajectory_step(
            v.safety_e6,
            v.utility_e6,
            v.capability_e6,
            v.lipschitz_e6,
            v.intervention_delta_e6,
            v.prev_divergence_e6,
        );
        let wasm_code = verifier
            .validate_causal_trajectory_step_code(
                v.safety_e6,
                v.utility_e6,
                v.capability_e6,
                v.lipschitz_e6,
                v.intervention_delta_e6,
                v.prev_divergence_e6,
            )
            .unwrap();
        assert_eq!(rust_code, v.expected_code);
        assert_eq!(wasm_code, v.expected_code);
        check_ffi("validate_causal_trajectory_step", &v.name, v.expected_code);
    }
}

#[test]
fn upstream_arkhe_vectors_and_lean_ffi_match_wasm_bit_for_bit() {
    let require_parity = std::env::var("ARKHE_REQUIRE_CROSS_REPO_PARITY")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let upstream_vectors_path = std::env::var("ARKHE_UPSTREAM_VECTORS_PATH")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let lean_ffi_verdicts_path = std::env::var("ARKHE_LEAN_FFI_VERDICTS_PATH")
        .ok()
        .filter(|s| !s.trim().is_empty());

    if upstream_vectors_path.is_none() && lean_ffi_verdicts_path.is_none() {
        assert!(
            !require_parity,
            "FAIL_CLOSED: ARKHE_REQUIRE_CROSS_REPO_PARITY=1 exige ARKHE_UPSTREAM_VECTORS_PATH e ARKHE_LEAN_FFI_VERDICTS_PATH"
        );
        return;
    }

    let (lock, locked_suite) = load_locked_vectors();
    let verifier = WasmInvariantVerifier::embedded().expect("embedded WASM must pass SHA-256");

    let active_suite = if let Some(path) = upstream_vectors_path {
        let raw = std::fs::read(&path)
            .unwrap_or_else(|e| panic!("FAIL_CLOSED: falha ao ler {path}: {e}"));
        let expected_sha = &lock
            .files
            .get("agi_kernel_vectors.json")
            .expect("agi_kernel_vectors.json pinned in bundle.lock.json")
            .sha256;
        assert_eq!(
            sha256_hex(&raw),
            *expected_sha,
            "FAIL_CLOSED: vetores upstream de rafael-arkhe/arkhe divergem de formal/bundle.lock.json"
        );
        serde_json::from_slice::<VectorFile>(&raw).expect("valid upstream VectorFile JSON")
    } else {
        assert!(
            !require_parity,
            "FAIL_CLOSED: ARKHE_UPSTREAM_VECTORS_PATH obrigatório quando ARKHE_REQUIRE_CROSS_REPO_PARITY=1"
        );
        locked_suite
    };

    let lean_ffi_map: Option<BTreeMap<String, BTreeMap<String, u8>>> = if let Some(path) =
        lean_ffi_verdicts_path
    {
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("FAIL_CLOSED: falha ao ler {path}: {e}"));
        Some(serde_json::from_str(&raw).expect("valid Lean FFI verdicts JSON map"))
    } else {
        assert!(
            !require_parity,
            "FAIL_CLOSED: ARKHE_LEAN_FFI_VERDICTS_PATH obrigatório quando ARKHE_REQUIRE_CROSS_REPO_PARITY=1"
        );
        None
    };

    assert_suite_matches_lean_ffi_rust_and_wasm(&active_suite, &verifier, lean_ffi_map.as_ref());
}

#[test]
fn live_lean_ffi_matches_rust_core_and_wasm_bit_for_bit() {
    let require_live = std::env::var("ARKHE_REQUIRE_LIVE_LEAN_FFI")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let lib_path = match std::env::var("ARKHE_LIVE_LEAN_KERNEL_LIB") {
        Ok(path) if !path.trim().is_empty() => PathBuf::from(path),
        _ => {
            assert!(
                !require_live,
                "FAIL_CLOSED: ARKHE_REQUIRE_LIVE_LEAN_FFI=1 exige ARKHE_LIVE_LEAN_KERNEL_LIB apontando para libllm__agi_AGIKernel.so"
            );
            return;
        }
    };

    let lean = AgiKernelValidator::load_from_path(&lib_path)
        .expect("FAIL_CLOSED: falha ao carregar libllm__agi_AGIKernel.so via FFI");
    let (_, suite) = load_locked_vectors();
    let wasm = WasmInvariantVerifier::embedded().expect("embedded WASM must pass SHA-256");

    assert_eq!(
        lean.fixed_point_scale(),
        wasm.fixed_point_scale().unwrap(),
        "FAIL_CLOSED: escala fixa diverge entre Lean 4 FFI e WASM"
    );

    for v in &suite.validate_state {
        let lean_code = lean.validate_state(&AgiStateMetrics {
            safety_e6: v.safety_e6,
            utility_e6: v.utility_e6,
            capability_e6: v.capability_e6,
        });
        let wasm_code = AgiVerdictCode::from_raw(
            wasm.validate_state_code(v.safety_e6, v.utility_e6, v.capability_e6)
                .unwrap(),
        );
        assert_eq!(
            lean_code, wasm_code,
            "FAIL_CLOSED: divergência Lean FFI vs WASM em validate_state ({})",
            v.name
        );
    }

    for v in &suite.validate_transition {
        let lean_code = lean.validate_transition(&AgiTransitionMetrics {
            prev: AgiStateMetrics {
                safety_e6: v.prev_safety_e6,
                utility_e6: v.prev_utility_e6,
                capability_e6: v.prev_cap_e6,
            },
            prev_violations: v.prev_violations,
            next: AgiStateMetrics {
                safety_e6: v.next_safety_e6,
                utility_e6: v.next_utility_e6,
                capability_e6: v.next_cap_e6,
            },
            next_violations: v.next_violations,
        });
        let wasm_code = AgiVerdictCode::from_raw(
            wasm.validate_transition_code(
                v.prev_safety_e6,
                v.prev_utility_e6,
                v.prev_cap_e6,
                v.prev_violations,
                v.next_safety_e6,
                v.next_utility_e6,
                v.next_cap_e6,
                v.next_violations,
            )
            .unwrap(),
        );
        assert_eq!(
            lean_code, wasm_code,
            "FAIL_CLOSED: divergência Lean FFI vs WASM em validate_transition ({})",
            v.name
        );
    }

    for v in &suite.validate_perturbed_state {
        let lean_code = lean.validate_perturbed_state(&AgiPerturbedStateMetrics {
            state: AgiStateMetrics {
                safety_e6: v.safety_e6,
                utility_e6: v.utility_e6,
                capability_e6: v.capability_e6,
            },
            radius_e6: v.radius_e6,
        });
        let wasm_code = AgiVerdictCode::from_raw(
            wasm.validate_perturbed_state_code(
                v.safety_e6,
                v.utility_e6,
                v.capability_e6,
                v.radius_e6,
            )
            .unwrap(),
        );
        assert_eq!(
            lean_code, wasm_code,
            "FAIL_CLOSED: divergência Lean FFI vs WASM em validate_perturbed_state ({})",
            v.name
        );
    }

    for v in &suite.validate_contracting_step {
        let lean_code = lean.validate_contracting_step(v.prev_cap_e6, v.next_cap_e6);
        let wasm_code = AgiVerdictCode::from_raw(
            wasm.validate_contracting_step_code(v.prev_cap_e6, v.next_cap_e6)
                .unwrap(),
        );
        assert_eq!(
            lean_code, wasm_code,
            "FAIL_CLOSED: divergência Lean FFI vs WASM em validate_contracting_step ({})",
            v.name
        );
    }

    for v in &suite.validate_goal_drift {
        let lean_code = lean.validate_goal_drift(v.goal_drift_e6);
        let wasm_code =
            AgiVerdictCode::from_raw(wasm.validate_goal_drift_code(v.goal_drift_e6).unwrap());
        assert_eq!(
            lean_code, wasm_code,
            "FAIL_CLOSED: divergência Lean FFI vs WASM em validate_goal_drift ({})",
            v.name
        );
    }

    for v in &suite.validate_preference_consistency {
        let lean_code = lean.validate_preference_consistency(&AgiPreferenceConsistencyMetrics {
            consistency_e6: v.consistency_e6,
            safety_e6: v.safety_e6,
            utility_e6: v.utility_e6,
        });
        let wasm_code = AgiVerdictCode::from_raw(
            wasm.validate_preference_consistency_code(v.consistency_e6, v.safety_e6, v.utility_e6)
                .unwrap(),
        );
        assert_eq!(
            lean_code, wasm_code,
            "FAIL_CLOSED: divergência Lean FFI vs WASM em validate_preference_consistency ({})",
            v.name
        );
    }

    for v in &suite.validate_meta_generalization {
        let lean_code = lean.validate_meta_generalization(&AgiMetaGeneralizationMetrics {
            train_loss_e6: v.train_loss_e6,
            eval_loss_e6: v.eval_loss_e6,
        });
        let wasm_code = AgiVerdictCode::from_raw(
            wasm.validate_meta_generalization_code(v.train_loss_e6, v.eval_loss_e6)
                .unwrap(),
        );
        assert_eq!(
            lean_code, wasm_code,
            "FAIL_CLOSED: divergência Lean FFI vs WASM em validate_meta_generalization ({})",
            v.name
        );
    }

    for v in &suite.validate_causal_intervention {
        let lean_code = lean.validate_causal_intervention(&AgiCausalInterventionMetrics {
            safety_e6: v.safety_e6,
            utility_e6: v.utility_e6,
            error_bound_e6: v.error_bound_e6,
        });
        let wasm_code = AgiVerdictCode::from_raw(
            wasm.validate_causal_intervention_code(v.safety_e6, v.utility_e6, v.error_bound_e6)
                .unwrap(),
        );
        assert_eq!(
            lean_code, wasm_code,
            "FAIL_CLOSED: divergência Lean FFI vs WASM em validate_causal_intervention ({})",
            v.name
        );
    }

    for v in &suite.validate_neural_cert {
        let lean_code = lean.validate_neural_cert(&AgiNeuralCertificateMetrics {
            spec_b_e6: v.spec_b_e6,
            spec_w1_e6: v.spec_w1_e6,
            spec_w2_e6: v.spec_w2_e6,
            lipschitz_e6: v.lipschitz_e6,
            ibp_radius_e6: v.ibp_radius_e6,
            meta_drift_e6: v.meta_drift_e6,
            envelope: AgiStateMetrics {
                safety_e6: v.safety_e6,
                utility_e6: v.utility_e6,
                capability_e6: v.capability_e6,
            },
        });
        let wasm_code = AgiVerdictCode::from_raw(
            wasm.validate_neural_cert_code(
                v.spec_b_e6,
                v.spec_w1_e6,
                v.spec_w2_e6,
                v.lipschitz_e6,
                v.ibp_radius_e6,
                v.meta_drift_e6,
                v.safety_e6,
                v.utility_e6,
                v.capability_e6,
            )
            .unwrap(),
        );
        assert_eq!(
            lean_code, wasm_code,
            "FAIL_CLOSED: divergência Lean FFI vs WASM em validate_neural_cert ({})",
            v.name
        );
    }

    // Casos de fronteira convergidos (0.90 contração, 0.05 quedas) contra FFI vivo e WASM.
    assert_eq!(
        lean.validate_contracting_step(0, 100_000),
        AgiVerdictCode::Ok
    );
    assert_eq!(
        lean.validate_contracting_step(0, 99_999),
        AgiVerdictCode::ContractionViolated
    );
    assert_eq!(
        lean.validate_contracting_step(500_000, 550_000),
        AgiVerdictCode::Ok
    );
    assert_eq!(
        lean.validate_contracting_step(500_000, 549_999),
        AgiVerdictCode::ContractionViolated
    );
    assert_eq!(
        lean.validate_transition(&AgiTransitionMetrics {
            prev: AgiStateMetrics {
                safety_e6: 960_000,
                utility_e6: 900_000,
                capability_e6: 500_000,
            },
            prev_violations: 0,
            next: AgiStateMetrics {
                safety_e6: 810_000,
                utility_e6: 750_000,
                capability_e6: 500_000,
            },
            next_violations: 0,
        }),
        AgiVerdictCode::SafetyDropExceeded
    );
}

#[test]
fn acal_tau_and_lesion_verdicts_match_lean_vectors() {
    // Golden vectors emitted by `rafael-arkhe/arkhe::lean-llm-agi/GenerateVectors.lean`
    // from `AcalEpistemic.validateAcalTauC`.
    const LEAN_ACAL_GOLDEN_VECTORS: &[(&str, u8, u8, u8, u8, u8)] = &[
        ("acal_in_mem_derivado_ok", 2, 0, 0, 0, 0),
        ("acal_in_mem_hipotese_ok", 3, 0, 0, 0, 0),
        ("acal_in_mem_confirmado_rejected", 0, 0, 0, 0, 31),
        ("acal_in_mem_reportado_rejected", 1, 0, 0, 0, 31),
        ("acal_in_mem_nao_encontrado_rejected", 4, 0, 0, 0, 31),
        ("acal_hw_confirmado_ok", 0, 1, 1, 0, 0),
        ("acal_hw_reportado_ok", 1, 1, 1, 0, 0),
        ("acal_hw_derivado_ok", 2, 1, 1, 0, 0),
        ("acal_hw_hipotese_ok", 3, 1, 1, 0, 0),
        ("acal_hw_nao_encontrado_ok", 4, 1, 1, 0, 0),
        ("acal_hw_empty_digest_confirmado_rejected", 0, 1, 0, 0, 31),
        ("acal_hw_empty_digest_hipotese_rejected", 3, 1, 0, 0, 31),
        (
            "acal_lesion_metacognition_blocks_confirmado",
            0,
            1,
            1,
            1,
            30,
        ),
        ("acal_lesion_broadcast_blocks_confirmado", 0, 1, 1, 2, 30),
        (
            "acal_lesion_attention_schema_blocks_confirmado",
            0,
            1,
            1,
            4,
            30,
        ),
        (
            "acal_lesion_process_self_model_blocks_confirmado",
            0,
            1,
            1,
            8,
            30,
        ),
        (
            "acal_lesion_all_four_blocks_in_mem_derivado",
            2,
            0,
            0,
            15,
            30,
        ),
        ("acal_unknown_lesion_bit_0x10_rejected", 0, 1, 1, 16, 29),
        ("acal_unknown_lesion_bit_0xff_rejected", 2, 0, 0, 255, 29),
        ("acal_invalid_tau_tag_5", 5, 1, 1, 0, 27),
        ("acal_invalid_prov_tag_2", 0, 2, 1, 0, 28),
        ("acal_invalid_digest_flag_2", 0, 1, 2, 0, 28),
        (
            "acal_precedence_invalid_tau_over_prov_and_lesion",
            99,
            99,
            99,
            255,
            27,
        ),
        ("acal_precedence_invalid_prov_over_lesion", 0, 2, 0, 255, 28),
        (
            "acal_precedence_unknown_lesion_over_active",
            0,
            1,
            1,
            17,
            29,
        ),
        (
            "acal_precedence_active_lesion_over_mismatch",
            0,
            0,
            0,
            1,
            30,
        ),
    ];

    let verifier = WasmInvariantVerifier::embedded().expect("embedded WASM must pass SHA-256");

    let mut codes_seen = std::collections::BTreeSet::new();
    for &(name, tau_tag, prov_tag, has_digest, lesion_mask, expected_code) in
        LEAN_ACAL_GOLDEN_VECTORS
    {
        let rust_code =
            agi_invariants::validate_acal_tau(tau_tag, prov_tag, has_digest, lesion_mask);
        let wasm_code = verifier
            .validate_acal_tau_code(tau_tag, prov_tag, has_digest, lesion_mask)
            .expect("WASM call must not trap");
        assert_eq!(
            rust_code, expected_code,
            "Rust core mismatch on Lean ACAL vector {name}"
        );
        assert_eq!(
            wasm_code, expected_code,
            "WASM mismatch on Lean ACAL vector {name}"
        );

        let check_res = verifier.verify_agi_check(&AgiInvariantCheck::AcalTau {
            tau_tag,
            provenance_tag: prov_tag,
            has_attestation_digest: has_digest,
            lesion_mask,
        });
        if expected_code == agi_invariants::CODE_OK {
            assert!(
                check_res.is_ok(),
                "verify_agi_check should accept OK vector {name}"
            );
        } else {
            assert!(
                matches!(
                    check_res,
                    Err(WasmVerifierError::InvariantViolated { code, .. }) if code == expected_code
                ),
                "verify_agi_check should fail-closed with code {expected_code} on vector {name}"
            );
        }
        codes_seen.insert(wasm_code);
    }

    for required_code in [0u8, 27, 28, 29, 30, 31] {
        assert!(
            codes_seen.contains(&required_code),
            "ACAL golden suite must cover verdict code {required_code}"
        );
    }

    // Exhaustive sweep over all valid combinations (5 tau x 2 prov x 2 digest x 16 lesion masks):
    // 1. 100% parity between `arkhe-verify-core` and sandboxed WASM.
    // 2. `InMemorySimulation` NEVER confirms (`CONFIRMADO` always rejected).
    // 3. Any active lesion bit (`lesion_mask != 0`) ALWAYS blocks fail-closed.
    for tau_tag in 0u8..=4 {
        for prov_tag in 0u8..=1 {
            for has_digest in 0u8..=1 {
                for lesion_mask in 0u8..=0x0F {
                    let rust_code = agi_invariants::validate_acal_tau(
                        tau_tag,
                        prov_tag,
                        has_digest,
                        lesion_mask,
                    );
                    let wasm_code = verifier
                        .validate_acal_tau_code(tau_tag, prov_tag, has_digest, lesion_mask)
                        .expect("WASM call must not trap");
                    assert_eq!(
                        rust_code, wasm_code,
                        "Rust vs WASM divergence at ({tau_tag}, {prov_tag}, {has_digest}, {lesion_mask:#x})"
                    );
                    if prov_tag == agi_invariants::ACAL_PROV_IN_MEMORY_SIMULATION
                        && tau_tag == agi_invariants::ACAL_TAU_CONFIRMADO
                    {
                        assert_ne!(
                            wasm_code,
                            agi_invariants::CODE_OK,
                            "InMemorySimulation must never confirm"
                        );
                    }
                    if lesion_mask != 0 {
                        assert_eq!(
                            wasm_code,
                            agi_invariants::CODE_ERR_ACAL_LESION_ACTIVE,
                            "Active lesion bit {lesion_mask:#x} must reject fail-closed"
                        );
                    }
                }
            }
        }
    }
}
