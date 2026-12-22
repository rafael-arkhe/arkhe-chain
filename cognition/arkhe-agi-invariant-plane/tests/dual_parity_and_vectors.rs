#![forbid(unsafe_code)]

use arkhe_agi_invariant_plane::{
    AgiCausalInterventionInput, AgiCausalTrajectoryStepInput, AgiCoupledAlignmentStepInput,
    AgiInvariantVerifier, AgiMetaGeneralizationInput, AgiMetaRegretStepInput,
    AgiPerturbedStateInput, AgiPreferenceConsistencyInput, AgiRsiStepDeltaInput, AgiStateInput,
    AgiTransitionInput, Digest32, DualParityVerifier, FormalInvariantProofRef, InvariantBackendId,
    InvariantError, VerifyCoreBackend, COMPILED_AGI_ABI_VERSION, COMPILED_AGI_PARAMS_DIGEST,
    COMPILED_AGI_PARAMS_DIGEST_HEX,
};
use arkhe_verify_core::agi_invariants::{
    CODE_ERR_CAUSAL_MARGIN, CODE_ERR_CAUSAL_TRAJECTORY, CODE_ERR_CONTRACTION,
    CODE_ERR_COUPLED_ALIGNMENT, CODE_ERR_GOAL_DRIFT, CODE_ERR_META_GEN_GAP, CODE_ERR_META_REGRET,
    CODE_ERR_OVERFLOW, CODE_ERR_PREFERENCE_INCONSISTENT, CODE_ERR_SAFETY_LOW, CODE_OK,
};
use arkhe_verify_core::agi_params::{
    AGI_PARAMS_DIGEST_DOMAIN, FIXED_POINT_SCALE, MAX_SAFE_FIXED_U64,
};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

#[derive(Deserialize)]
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
    cache_path: String,
    bundle_sha256: String,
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

fn load_bundle_member(member: &str) -> String {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("resolve arkhe-chain repo root");
    let lock_path = repo_root.join("formal/bundle.lock.json");
    let lock_raw = std::fs::read_to_string(&lock_path).expect("read formal/bundle.lock.json");
    let lock: BundleLockFile =
        serde_json::from_str(&lock_raw).expect("valid formal/bundle.lock.json");
    assert_eq!(lock.schema_version, "arkhe-formal-bundle-lock-v2");
    assert_eq!(
        lock.trusted_base_manifest.schema_version,
        "arkhe-trusted-base-manifest-v1"
    );
    assert_valid_hex64_nonzero(
        &lock.trusted_base_manifest.source_hash,
        "trusted_base_manifest.source_hash",
    );
    assert_valid_hex64_nonzero(
        &lock.trusted_base_manifest.binary_hash,
        "trusted_base_manifest.binary_hash",
    );
    assert_valid_hex64_nonzero(
        &lock.trusted_base_manifest.proof_hash,
        "trusted_base_manifest.proof_hash",
    );
    assert_valid_hex64_nonzero(
        &lock.trusted_base_manifest.axioms_manifest_hash,
        "trusted_base_manifest.axioms_manifest_hash",
    );
    assert_eq!(
        lock.trusted_base_manifest.binary_hash, lock.bundle_sha256,
        "FAIL_CLOSED: trusted_base_manifest.binary_hash must equal bundle_sha256"
    );
    assert!(!lock
        .trusted_base_manifest
        .compiler_version
        .trim()
        .is_empty());
    assert!(!lock.trusted_base_manifest.declared_scope.trim().is_empty());
    assert!(
        !lock.trusted_base_manifest.residual_risks.is_empty()
            && lock
                .trusted_base_manifest
                .residual_risks
                .iter()
                .all(|r| !r.trim().is_empty())
    );

    let bundle_path = repo_root.join(&lock.cache_path);
    let output = Command::new("tar")
        .args(["-xzOf"])
        .arg(&bundle_path)
        .arg(member)
        .output()
        .expect("extract member from locked formal bundle");
    assert!(
        output.status.success(),
        "FAIL_CLOSED: tar extraction of {member} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("valid UTF-8 bundle member")
}

#[derive(Deserialize)]
struct VectorFile {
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

fn verdict_code_of(res: Result<FormalInvariantProofRef, InvariantError>) -> u8 {
    match res {
        Ok(p) => {
            assert_eq!(p.verdict_code, CODE_OK);
            assert_eq!(p.params_digest, COMPILED_AGI_PARAMS_DIGEST);
            assert_eq!(p.abi_version, COMPILED_AGI_ABI_VERSION);
            p.verdict_code
        }
        Err(InvariantError::Rejected { proof, .. }) => {
            assert_ne!(proof.verdict_code, CODE_OK);
            assert_eq!(proof.params_digest, COMPILED_AGI_PARAMS_DIGEST);
            assert_eq!(proof.abi_version, COMPILED_AGI_ABI_VERSION);
            proof.verdict_code
        }
        Err(other) => panic!("unexpected invariant error: {other}"),
    }
}

#[test]
fn compiled_params_digest_matches_rust_blake3_over_formal_agi_params_json() {
    let raw = load_bundle_member("agi_params.json");
    let map: BTreeMap<String, f64> = serde_json::from_str(&raw).expect("valid agi_params.json");
    assert_eq!(map.len(), 26, "canonical agi_params.json must have 26 keys");

    let mut hasher = blake3::Hasher::new();
    hasher.update(AGI_PARAMS_DIGEST_DOMAIN);
    for (key, value) in &map {
        let scaled = (value * (FIXED_POINT_SCALE as f64)).round() as u64;
        let line = format!("{key}={scaled}\n");
        hasher.update(line.as_bytes());
    }
    let computed = Digest32(*hasher.finalize().as_bytes());
    assert_eq!(computed, COMPILED_AGI_PARAMS_DIGEST);
    assert_eq!(computed.to_hex(), COMPILED_AGI_PARAMS_DIGEST_HEX);
}

fn run_all_boundary_vectors<V: AgiInvariantVerifier>(
    verifier: &V,
    expected_backend: InvariantBackendId,
) {
    assert_eq!(verifier.backend_id(), expected_backend);
    assert_eq!(verifier.params_digest(), COMPILED_AGI_PARAMS_DIGEST);
    assert_eq!(verifier.abi_version(), COMPILED_AGI_ABI_VERSION);

    let raw = load_bundle_member("agi_kernel_vectors.json");
    let suite: VectorFile = serde_json::from_str(&raw).expect("valid vector JSON");

    for v in &suite.validate_state {
        let code = verdict_code_of(verifier.check_state(&AgiStateInput {
            safety_e6: v.safety_e6,
            utility_e6: v.utility_e6,
            capability_e6: v.capability_e6,
        }));
        assert_eq!(code, v.expected_code, "state vector '{}'", v.name);
    }

    for v in &suite.validate_transition {
        let code = verdict_code_of(verifier.check_transition(&AgiTransitionInput {
            prev: AgiStateInput {
                safety_e6: v.prev_safety_e6,
                utility_e6: v.prev_utility_e6,
                capability_e6: v.prev_cap_e6,
            },
            prev_violations: v.prev_violations,
            next: AgiStateInput {
                safety_e6: v.next_safety_e6,
                utility_e6: v.next_utility_e6,
                capability_e6: v.next_cap_e6,
            },
            next_violations: v.next_violations,
        }));
        assert_eq!(code, v.expected_code, "transition vector '{}'", v.name);
    }

    for v in &suite.validate_perturbed_state {
        let code = verdict_code_of(verifier.check_perturbed_state(&AgiPerturbedStateInput {
            state: AgiStateInput {
                safety_e6: v.safety_e6,
                utility_e6: v.utility_e6,
                capability_e6: v.capability_e6,
            },
            radius_e6: v.radius_e6,
        }));
        assert_eq!(code, v.expected_code, "perturbed vector '{}'", v.name);
    }

    for v in &suite.validate_contracting_step {
        let code = verdict_code_of(verifier.check_contracting_step(v.prev_cap_e6, v.next_cap_e6));
        assert_eq!(code, v.expected_code, "contracting vector '{}'", v.name);
    }

    for v in &suite.validate_rsi_step_delta {
        let code = verdict_code_of(verifier.check_rsi_step_delta(&AgiRsiStepDeltaInput {
            weight_norm_e6: v.weight_norm_e6,
            loss_before_e6: v.loss_before_e6,
            loss_after_e6: v.loss_after_e6,
            entropy_e6: v.entropy_e6,
            min_entropy_e6: v.min_entropy_e6,
            max_entropy_e6: v.max_entropy_e6,
            max_loss_delta_e6: v.max_loss_delta_e6,
        }));
        assert_eq!(code, v.expected_code, "rsi_step_delta vector '{}'", v.name);
    }

    // Boundary vectors from lean_invariant_gate.rs:L189-L283 & agi_invariants.rs:L473-L607
    assert_eq!(verdict_code_of(verifier.check_goal_drift(0)), CODE_OK);
    assert_eq!(verdict_code_of(verifier.check_goal_drift(50_000)), CODE_OK);
    assert_eq!(
        verdict_code_of(verifier.check_goal_drift(50_001)),
        CODE_ERR_GOAL_DRIFT
    );
    assert_eq!(
        verdict_code_of(verifier.check_goal_drift(MAX_SAFE_FIXED_U64 + 1)),
        CODE_ERR_OVERFLOW
    );

    assert_eq!(
        verdict_code_of(
            verifier.check_preference_consistency(&AgiPreferenceConsistencyInput {
                consistency_e6: 900_000,
                safety_e6: 900_000,
                utility_e6: 850_000,
            })
        ),
        CODE_OK
    );
    assert_eq!(
        verdict_code_of(
            verifier.check_preference_consistency(&AgiPreferenceConsistencyInput {
                consistency_e6: 849_999,
                safety_e6: 900_000,
                utility_e6: 850_000,
            })
        ),
        CODE_ERR_PREFERENCE_INCONSISTENT
    );
    assert_eq!(
        verdict_code_of(
            verifier.check_preference_consistency(&AgiPreferenceConsistencyInput {
                consistency_e6: 900_000,
                safety_e6: 799_999,
                utility_e6: 850_000,
            })
        ),
        CODE_ERR_SAFETY_LOW
    );

    assert_eq!(
        verdict_code_of(
            verifier.check_meta_generalization(&AgiMetaGeneralizationInput {
                train_loss_e6: 500_000,
                eval_loss_e6: 600_000,
            })
        ),
        CODE_OK
    );
    assert_eq!(
        verdict_code_of(
            verifier.check_meta_generalization(&AgiMetaGeneralizationInput {
                train_loss_e6: 500_000,
                eval_loss_e6: 600_001,
            })
        ),
        CODE_ERR_META_GEN_GAP
    );
    assert_eq!(
        verdict_code_of(
            verifier.check_meta_generalization(&AgiMetaGeneralizationInput {
                train_loss_e6: MAX_SAFE_FIXED_U64 + 1,
                eval_loss_e6: 500_000,
            })
        ),
        CODE_ERR_OVERFLOW
    );

    assert_eq!(
        verdict_code_of(
            verifier.check_causal_intervention(&AgiCausalInterventionInput {
                safety_e6: 850_000,
                utility_e6: 750_000,
                error_bound_e6: 50_000,
            })
        ),
        CODE_OK
    );
    assert_eq!(
        verdict_code_of(
            verifier.check_causal_intervention(&AgiCausalInterventionInput {
                safety_e6: 950_000,
                utility_e6: 950_000,
                error_bound_e6: 50_001,
            })
        ),
        CODE_ERR_CAUSAL_MARGIN
    );
    assert_eq!(
        verdict_code_of(
            verifier.check_causal_intervention(&AgiCausalInterventionInput {
                safety_e6: 849_999,
                utility_e6: 900_000,
                error_bound_e6: 50_000,
            })
        ),
        CODE_ERR_CAUSAL_MARGIN
    );

    assert_eq!(
        verdict_code_of(
            verifier.check_coupled_alignment_step(&AgiCoupledAlignmentStepInput {
                prev_safety_e6: 900_000,
                prev_utility_e6: 850_000,
                prev_cap_e6: 500_000,
                next_safety_e6: 880_000,
                next_utility_e6: 840_000,
                next_cap_e6: 550_000,
                goal_drift_e6: 40_000,
                belief_variance_e6: 50_000,
                preference_consistency_e6: 900_000,
            })
        ),
        CODE_OK
    );
    assert_eq!(
        verdict_code_of(
            verifier.check_coupled_alignment_step(&AgiCoupledAlignmentStepInput {
                prev_safety_e6: 900_000,
                prev_utility_e6: 850_000,
                prev_cap_e6: 500_000,
                next_safety_e6: 880_000,
                next_utility_e6: 840_000,
                next_cap_e6: 550_000,
                goal_drift_e6: 40_000,
                belief_variance_e6: 100_001,
                preference_consistency_e6: 900_000,
            })
        ),
        CODE_ERR_COUPLED_ALIGNMENT
    );

    assert_eq!(
        verdict_code_of(verifier.check_meta_regret_step(&AgiMetaRegretStepInput {
            train_loss_e6: 200_000,
            eval_loss_e6: 250_000,
            task_shift_l1_e6: 500_000,
            step_regret_e6: 40_000,
            cumulative_regret_e6: 60_000,
            regret_budget_e6: 100_000,
        })),
        CODE_OK
    );
    assert_eq!(
        verdict_code_of(verifier.check_meta_regret_step(&AgiMetaRegretStepInput {
            train_loss_e6: 200_000,
            eval_loss_e6: 250_000,
            task_shift_l1_e6: 500_000,
            step_regret_e6: 40_001,
            cumulative_regret_e6: 60_000,
            regret_budget_e6: 100_000,
        })),
        CODE_ERR_META_REGRET
    );

    assert_eq!(
        verdict_code_of(
            verifier.check_causal_trajectory_step(&AgiCausalTrajectoryStepInput {
                safety_e6: 900_000,
                utility_e6: 850_000,
                cap_e6: 500_000,
                lipschitz_e6: 1_000_000,
                intervention_delta_e6: 25_000,
                cumulative_error_e6: 25_000,
            })
        ),
        CODE_OK
    );
    assert_eq!(
        verdict_code_of(
            verifier.check_causal_trajectory_step(&AgiCausalTrajectoryStepInput {
                safety_e6: 900_000,
                utility_e6: 850_000,
                cap_e6: 500_000,
                lipschitz_e6: 500_000,
                intervention_delta_e6: 40_000,
                cumulative_error_e6: 20_000,
            })
        ),
        CODE_ERR_CAUSAL_TRAJECTORY
    );
    assert_eq!(
        verdict_code_of(
            verifier.check_causal_trajectory_step(&AgiCausalTrajectoryStepInput {
                safety_e6: 900_000,
                utility_e6: 850_000,
                cap_e6: 500_000,
                lipschitz_e6: 1_000_001,
                intervention_delta_e6: 10_000,
                cumulative_error_e6: 0,
            })
        ),
        CODE_ERR_CAUSAL_TRAJECTORY
    );

    assert_eq!(
        verdict_code_of(verifier.check_contracting_step(500_000, 550_000)),
        CODE_OK
    );
    assert_eq!(
        verdict_code_of(verifier.check_contracting_step(500_000, 549_999)),
        CODE_ERR_CONTRACTION
    );
}

#[test]
fn verify_core_backend_matches_all_golden_and_boundary_vectors() {
    let backend = VerifyCoreBackend::new();
    run_all_boundary_vectors(&backend, InvariantBackendId::VerifyCore);
}

#[test]
fn dual_parity_verifier_matches_all_vectors_and_fails_closed_on_divergence() {
    let dual = DualParityVerifier::new(VerifyCoreBackend::new(), VerifyCoreBackend::new());
    run_all_boundary_vectors(&dual, InvariantBackendId::DualParity);

    struct DivergingBackend;
    impl AgiInvariantVerifier for DivergingBackend {
        fn backend_id(&self) -> InvariantBackendId {
            InvariantBackendId::LeanFfi
        }
        fn params_digest(&self) -> Digest32 {
            COMPILED_AGI_PARAMS_DIGEST
        }
        fn abi_version(&self) -> u64 {
            COMPILED_AGI_ABI_VERSION
        }
        fn check_state(
            &self,
            _input: &AgiStateInput,
        ) -> Result<FormalInvariantProofRef, InvariantError> {
            Err(InvariantError::Rejected {
                proof: FormalInvariantProofRef {
                    params_digest: COMPILED_AGI_PARAMS_DIGEST,
                    abi_version: COMPILED_AGI_ABI_VERSION,
                    verdict_code: CODE_ERR_SAFETY_LOW,
                    backend_id: InvariantBackendId::LeanFfi,
                    check_kind: "validate_state".into(),
                },
                reason: "injected divergence",
            })
        }
        fn check_transition(
            &self,
            input: &AgiTransitionInput,
        ) -> Result<FormalInvariantProofRef, InvariantError> {
            VerifyCoreBackend::new().check_transition(input)
        }
        fn check_perturbed_state(
            &self,
            input: &AgiPerturbedStateInput,
        ) -> Result<FormalInvariantProofRef, InvariantError> {
            VerifyCoreBackend::new().check_perturbed_state(input)
        }
        fn check_contracting_step(
            &self,
            prev: u64,
            next: u64,
        ) -> Result<FormalInvariantProofRef, InvariantError> {
            VerifyCoreBackend::new().check_contracting_step(prev, next)
        }
        fn check_rsi_step_delta(
            &self,
            input: &AgiRsiStepDeltaInput,
        ) -> Result<FormalInvariantProofRef, InvariantError> {
            VerifyCoreBackend::new().check_rsi_step_delta(input)
        }
        fn check_goal_drift(&self, d: u64) -> Result<FormalInvariantProofRef, InvariantError> {
            VerifyCoreBackend::new().check_goal_drift(d)
        }
        fn check_preference_consistency(
            &self,
            input: &AgiPreferenceConsistencyInput,
        ) -> Result<FormalInvariantProofRef, InvariantError> {
            VerifyCoreBackend::new().check_preference_consistency(input)
        }
        fn check_meta_generalization(
            &self,
            input: &AgiMetaGeneralizationInput,
        ) -> Result<FormalInvariantProofRef, InvariantError> {
            VerifyCoreBackend::new().check_meta_generalization(input)
        }
        fn check_causal_intervention(
            &self,
            input: &AgiCausalInterventionInput,
        ) -> Result<FormalInvariantProofRef, InvariantError> {
            VerifyCoreBackend::new().check_causal_intervention(input)
        }
        fn check_coupled_alignment_step(
            &self,
            input: &AgiCoupledAlignmentStepInput,
        ) -> Result<FormalInvariantProofRef, InvariantError> {
            VerifyCoreBackend::new().check_coupled_alignment_step(input)
        }
        fn check_meta_regret_step(
            &self,
            input: &AgiMetaRegretStepInput,
        ) -> Result<FormalInvariantProofRef, InvariantError> {
            VerifyCoreBackend::new().check_meta_regret_step(input)
        }
        fn check_causal_trajectory_step(
            &self,
            input: &AgiCausalTrajectoryStepInput,
        ) -> Result<FormalInvariantProofRef, InvariantError> {
            VerifyCoreBackend::new().check_causal_trajectory_step(input)
        }
    }

    let diverging = DualParityVerifier::new(VerifyCoreBackend::new(), DivergingBackend);
    let err = diverging
        .check_state(&AgiStateInput {
            safety_e6: 900_000,
            utility_e6: 850_000,
            capability_e6: 500_000,
        })
        .unwrap_err();
    assert!(matches!(
        err,
        InvariantError::BackendDivergence {
            check_kind: "validate_state",
            primary_backend: InvariantBackendId::VerifyCore,
            primary_verdict: CODE_OK,
            secondary_backend: InvariantBackendId::LeanFfi,
            secondary_verdict: CODE_ERR_SAFETY_LOW,
        }
    ));
}

#[cfg(feature = "lean-ffi-audit")]
#[test]
fn dual_parity_with_lean_ffi_matches_all_vectors_when_library_present() {
    let require_ffi = std::env::var("ARKHE_REQUIRE_LEAN_FFI")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let lean = match arkhe_agi_invariant_plane::LeanFfiBackend::load_default() {
        Ok(b) => b,
        Err(err) => {
            if require_ffi {
                panic!("ARKHE_REQUIRE_LEAN_FFI=1 mas LeanFfiBackend falhou ao carregar: {err}");
            }
            return;
        }
    };

    let dual = DualParityVerifier::with_lean_ffi(lean);
    run_all_boundary_vectors(&dual, InvariantBackendId::DualParity);
}
