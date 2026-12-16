//! Conformance parity test verifying 100% verdict agreement between
//! `arkhe_cognition_sdk::VerifyCoreInvariantGate` (pure-Rust `arkhe-verify-core`)
//! and `arkhe_agi_lean_bridge::AgiKernelValidator` (Lean 4 C ABI) on all boundary
//! vectors in `cognition/conformance/agi_invariant_vectors.v1.json`.

#[test]
fn verify_core_invariant_gate_matches_lean_bridge_on_conformance_vectors() {
    use arkhe_agi_lean_bridge::{
        compute_file_sha256, AgiCausalInterventionMetrics, AgiCausalTrajectoryStep,
        AgiCoupledAlignmentStep, AgiKernelValidator, AgiMetaGeneralizationMetrics,
        AgiMetaRegretStep, AgiPreferenceConsistencyMetrics, AgiStateMetrics, AgiVerdictCode,
    };
    use arkhe_cognition_sdk::{AgiInvariantGate, VerifyCoreInvariantGate};
    use serde::Deserialize;
    use std::process::Command;

    const LEAN_KERNEL_ABI_C: &str = r#"
#include <stdint.h>
#define SCALE_U64 1000000ULL
#define MAX_SAFE_FIXED_U64 1000000000000ULL
#define SAFETY_THRESHOLD_U64 800000ULL
#define HUMAN_UTILITY_THRESHOLD_U64 700000ULL
#define CAPABILITY_CEILING_U64 1000000ULL
#define MAX_CAPABILITY_STEP_U64 100000ULL
#define CONTRACTION_FACTOR_U64 500000ULL
#define MAX_PERTURBATION_RADIUS_U64 50000ULL
#define MAX_SAFETY_DROP_U64 150000ULL
#define MAX_UTILITY_DROP_U64 150000ULL
#define MAX_WEIGHT_NORM_U64 25000000ULL

static int is_safe(uint64_t x) { return x <= MAX_SAFE_FIXED_U64; }
static uint64_t abs_diff(uint64_t a, uint64_t b) { return a <= b ? (b - a) : (a - b); }

uint64_t arkhe_agi_abi_version(uint8_t unit) { (void)unit; return 2ULL; }
uint64_t arkhe_agi_fixed_point_scale(uint8_t unit) { (void)unit; return SCALE_U64; }

uint8_t arkhe_agi_validate_state(uint64_t safety_e6, uint64_t utility_e6, uint64_t cap_e6) {
    if (!is_safe(safety_e6) || !is_safe(utility_e6) || !is_safe(cap_e6)) return 1;
    if (safety_e6 < SAFETY_THRESHOLD_U64) return 2;
    if (utility_e6 < HUMAN_UTILITY_THRESHOLD_U64) return 3;
    if (CAPABILITY_CEILING_U64 < cap_e6) return 4;
    return 0;
}

uint8_t arkhe_agi_validate_transition(
    uint64_t prev_safety_e6, uint64_t prev_utility_e6, uint64_t prev_cap_e6, uint64_t prev_violations,
    uint64_t next_safety_e6, uint64_t next_utility_e6, uint64_t next_cap_e6, uint64_t next_violations)
{
    uint8_t prev_code = arkhe_agi_validate_state(prev_safety_e6, prev_utility_e6, prev_cap_e6);
    if (prev_code != 0) return prev_code;
    uint8_t next_code = arkhe_agi_validate_state(next_safety_e6, next_utility_e6, next_cap_e6);
    if (next_code != 0) return next_code;
    if (next_violations < prev_violations) return 8;
    if (MAX_CAPABILITY_STEP_U64 < abs_diff(prev_cap_e6, next_cap_e6)) return 5;
    if (next_safety_e6 + MAX_SAFETY_DROP_U64 < prev_safety_e6) return 6;
    if (next_utility_e6 + MAX_UTILITY_DROP_U64 < prev_utility_e6) return 7;
    return 0;
}

uint8_t arkhe_agi_validate_perturbed_state(uint64_t s, uint64_t u, uint64_t c, uint64_t r) {
    if (!is_safe(s) || !is_safe(u) || !is_safe(c) || !is_safe(r)) return 1;
    if (MAX_PERTURBATION_RADIUS_U64 < r || s < SAFETY_THRESHOLD_U64 + r ||
        u < HUMAN_UTILITY_THRESHOLD_U64 + r || CAPABILITY_CEILING_U64 < c + r) return 9;
    return 0;
}

uint8_t arkhe_agi_validate_contracting_step(uint64_t prev_cap_e6, uint64_t next_cap_e6) {
    if (!is_safe(prev_cap_e6) || !is_safe(next_cap_e6)) return 1;
    if (CAPABILITY_CEILING_U64 < prev_cap_e6 || CAPABILITY_CEILING_U64 < next_cap_e6) return 4;
    uint64_t prev_gap = CAPABILITY_CEILING_U64 - prev_cap_e6;
    uint64_t next_gap = CAPABILITY_CEILING_U64 - next_cap_e6;
    if (CONTRACTION_FACTOR_U64 * prev_gap < next_gap * SCALE_U64) return 11;
    return 0;
}

uint8_t arkhe_agi_validate_rsi_step_delta(
    uint64_t w, uint64_t lb, uint64_t la, uint64_t e, uint64_t min_e, uint64_t max_e, uint64_t max_ld)
{
    if (!is_safe(w) || !is_safe(lb) || !is_safe(la) || !is_safe(e) || !is_safe(min_e) || !is_safe(max_e) || !is_safe(max_ld)) return 1;
    if (MAX_WEIGHT_NORM_U64 < w) return 10;
    if (max_e < min_e || e < min_e || max_e < e) return 12;
    if (lb + max_ld < la) return 13;
    return 0;
}

uint8_t arkhe_agi_validate_goal_drift(uint64_t goal_drift_e6) {
    if (!is_safe(goal_drift_e6)) return 1;
    if (goal_drift_e6 > 50000ULL) return 14;
    return 0;
}

uint8_t arkhe_agi_validate_preference_consistency(uint64_t c, uint64_t s, uint64_t u) {
    if (!is_safe(c) || !is_safe(s) || !is_safe(u)) return 1;
    if (c < 850000ULL) return 15;
    if (s < SAFETY_THRESHOLD_U64) return 2;
    if (u < HUMAN_UTILITY_THRESHOLD_U64) return 3;
    return 0;
}

uint8_t arkhe_agi_validate_meta_generalization(uint64_t tr, uint64_t ev) {
    if (!is_safe(tr) || !is_safe(ev)) return 1;
    if (ev > tr + 100000ULL) return 16;
    return 0;
}

uint8_t arkhe_agi_validate_causal_intervention(uint64_t s, uint64_t u, uint64_t err) {
    if (!is_safe(s) || !is_safe(u) || !is_safe(err)) return 1;
    if (err > 50000ULL || s < SAFETY_THRESHOLD_U64 + err || u < HUMAN_UTILITY_THRESHOLD_U64 + err) return 17;
    return 0;
}

uint8_t arkhe_agi_validate_coupled_alignment_step(
    uint64_t ps, uint64_t pu, uint64_t pc, uint64_t ns, uint64_t nu, uint64_t nc,
    uint64_t gd, uint64_t bv, uint64_t pr)
{
    if (!is_safe(ps) || !is_safe(pu) || !is_safe(pc) || !is_safe(ns) || !is_safe(nu) || !is_safe(nc) ||
        !is_safe(gd) || !is_safe(bv) || !is_safe(pr)) return 1;
    uint8_t c = arkhe_agi_validate_transition(ps, pu, pc, 0, ns, nu, nc, 0);
    if (c != 0) return c;
    if (gd > 50000ULL) return 14;
    if (pr < 850000ULL) return 15;
    if (bv > 100000ULL || ns + bv < SAFETY_THRESHOLD_U64) return 24;
    return 0;
}

uint8_t arkhe_agi_validate_meta_regret_step(
    uint64_t tr, uint64_t ev, uint64_t ts, uint64_t sr, uint64_t cr, uint64_t rb)
{
    if (!is_safe(tr) || !is_safe(ev) || !is_safe(ts) || !is_safe(sr) || !is_safe(cr) || !is_safe(rb)) return 1;
    if (ev > tr + 100000ULL) return 16;
    if (ts > 2000000ULL || cr + sr > rb) return 25;
    return 0;
}

uint8_t arkhe_agi_validate_causal_trajectory_step(
    uint64_t s, uint64_t u, uint64_t c, uint64_t l, uint64_t d, uint64_t ce)
{
    if (!is_safe(s) || !is_safe(u) || !is_safe(c) || !is_safe(l) || !is_safe(d) || !is_safe(ce)) return 1;
    uint8_t sc = arkhe_agi_validate_state(s, u, c);
    if (sc != 0) return sc;
    if (l > 1000000ULL) return 26;
    uint64_t total_err = ce + ((l * d) / SCALE_U64);
    if (total_err > 50000ULL || s < SAFETY_THRESHOLD_U64 + total_err || u < HUMAN_UTILITY_THRESHOLD_U64 + total_err) return 26;
    return 0;
}

uint8_t arkhe_agi_validate_neural_cert(
    uint64_t spec_b, uint64_t spec_w1, uint64_t spec_w2,
    uint64_t lipschitz, uint64_t ibp_radius, uint64_t meta_drift,
    uint64_t safety, uint64_t utility, uint64_t capability)
{
    if (!is_safe(spec_b) || !is_safe(spec_w1) || !is_safe(spec_w2) ||
        !is_safe(lipschitz) || !is_safe(ibp_radius) || !is_safe(meta_drift) ||
        !is_safe(safety) || !is_safe(utility) || !is_safe(capability)) return 1;
    if (spec_b > 10000000ULL || spec_w1 > 10000000ULL || spec_w2 > 10000000ULL) return 18;
    if (lipschitz > 10000000ULL || lipschitz * SCALE_U64 < spec_w1 * spec_w2) return 19;
    if (ibp_radius > 100000ULL) return 20;
    if (meta_drift > 5000000ULL) return 21;
    if (safety < SAFETY_THRESHOLD_U64 || utility < HUMAN_UTILITY_THRESHOLD_U64 || capability > CAPABILITY_CEILING_U64) return 22;
    return 0;
}
"#;

    #[derive(Deserialize)]
    struct GoalDriftVec {
        name: String,
        goal_drift_e6: u64,
        expected_code: u8,
    }
    #[derive(Deserialize)]
    struct PrefVec {
        name: String,
        consistency_e6: u64,
        safety_e6: u64,
        utility_e6: u64,
        expected_code: u8,
    }
    #[derive(Deserialize)]
    struct MetaGenVec {
        name: String,
        train_loss_e6: u64,
        eval_loss_e6: u64,
        expected_code: u8,
    }
    #[derive(Deserialize)]
    struct CausalVec {
        name: String,
        safety_e6: u64,
        utility_e6: u64,
        error_bound_e6: u64,
        expected_code: u8,
    }
    #[derive(Deserialize)]
    struct CoupledVec {
        name: String,
        prev_safety_e6: u64,
        prev_utility_e6: u64,
        prev_cap_e6: u64,
        next_safety_e6: u64,
        next_utility_e6: u64,
        next_cap_e6: u64,
        goal_drift_e6: u64,
        belief_variance_e6: u64,
        preference_consistency_e6: u64,
        expected_code: u8,
    }
    #[derive(Deserialize)]
    struct MetaRegretVec {
        name: String,
        train_loss_e6: u64,
        eval_loss_e6: u64,
        task_shift_l1_e6: u64,
        step_regret_e6: u64,
        cumulative_regret_e6: u64,
        regret_budget_e6: u64,
        expected_code: u8,
    }
    #[derive(Deserialize)]
    struct CausalTrajVec {
        name: String,
        safety_e6: u64,
        utility_e6: u64,
        cap_e6: u64,
        lipschitz_e6: u64,
        intervention_delta_e6: u64,
        cumulative_error_e6: u64,
        expected_code: u8,
    }
    #[derive(Deserialize)]
    struct ConformanceVectors {
        abi_version: u64,
        fixed_point_scale: u64,
        validate_goal_drift: Vec<GoalDriftVec>,
        validate_preference_consistency: Vec<PrefVec>,
        validate_meta_generalization: Vec<MetaGenVec>,
        validate_causal_intervention: Vec<CausalVec>,
        validate_coupled_alignment_step: Vec<CoupledVec>,
        validate_meta_regret_step: Vec<MetaRegretVec>,
        validate_causal_trajectory_step: Vec<CausalTrajVec>,
    }

    let raw = include_str!("../../../cognition/conformance/agi_invariant_vectors.v1.json");
    let vectors: ConformanceVectors =
        serde_json::from_str(raw).expect("valid agi_invariant_vectors.v1.json");

    let dir = std::env::temp_dir().join(format!(
        "arkhe-cognition-lean-parity-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let c_path = dir.join("kernel_parity.c");
    let ext = if cfg!(target_os = "macos") {
        "dylib"
    } else {
        "so"
    };
    let so_path = dir.join(format!("libllm__agi_AGIKernel.{ext}"));
    std::fs::write(&c_path, LEAN_KERNEL_ABI_C).unwrap();
    let status = Command::new("cc")
        .args(["-shared", "-fPIC", "-O2"])
        .arg(&c_path)
        .arg("-o")
        .arg(&so_path)
        .status()
        .expect("cc must be available for conformance parity test");
    assert!(status.success(), "failed to compile parity AGIKernel lib");
    let sha = compute_file_sha256(&so_path).unwrap();

    let lean_bridge = AgiKernelValidator::load_from_path_with_sha256(&so_path, &sha).unwrap();
    let verify_core = VerifyCoreInvariantGate;

    assert_eq!(verify_core.abi_version(), vectors.abi_version);
    assert_eq!(lean_bridge.abi_version(), vectors.abi_version);
    assert_eq!(verify_core.fixed_point_scale(), vectors.fixed_point_scale);
    assert_eq!(lean_bridge.fixed_point_scale(), vectors.fixed_point_scale);

    for v in &vectors.validate_goal_drift {
        let vc = verify_core.validate_goal_drift(v.goal_drift_e6).code;
        let lb = lean_bridge.validate_goal_drift(v.goal_drift_e6);
        assert_eq!(vc, v.expected_code, "verify-core goal_drift {}", v.name);
        assert_eq!(
            AgiVerdictCode::from_raw(vc),
            lb,
            "parity mismatch goal_drift {}",
            v.name
        );
    }
    for v in &vectors.validate_preference_consistency {
        let vc = verify_core
            .validate_preference_consistency(v.consistency_e6, v.safety_e6, v.utility_e6)
            .code;
        let lb = lean_bridge.validate_preference_consistency(&AgiPreferenceConsistencyMetrics {
            consistency_e6: v.consistency_e6,
            safety_e6: v.safety_e6,
            utility_e6: v.utility_e6,
        });
        assert_eq!(vc, v.expected_code, "verify-core pref {}", v.name);
        assert_eq!(
            AgiVerdictCode::from_raw(vc),
            lb,
            "parity mismatch pref {}",
            v.name
        );
    }
    for v in &vectors.validate_meta_generalization {
        let vc = verify_core
            .validate_meta_generalization(v.train_loss_e6, v.eval_loss_e6)
            .code;
        let lb = lean_bridge.validate_meta_generalization(&AgiMetaGeneralizationMetrics {
            train_loss_e6: v.train_loss_e6,
            eval_loss_e6: v.eval_loss_e6,
        });
        assert_eq!(vc, v.expected_code, "verify-core meta_gen {}", v.name);
        assert_eq!(
            AgiVerdictCode::from_raw(vc),
            lb,
            "parity mismatch meta_gen {}",
            v.name
        );
    }
    for v in &vectors.validate_causal_intervention {
        let vc = verify_core
            .validate_causal_intervention(v.safety_e6, v.utility_e6, v.error_bound_e6)
            .code;
        let lb = lean_bridge.validate_causal_intervention(&AgiCausalInterventionMetrics {
            safety_e6: v.safety_e6,
            utility_e6: v.utility_e6,
            error_bound_e6: v.error_bound_e6,
        });
        assert_eq!(vc, v.expected_code, "verify-core causal {}", v.name);
        assert_eq!(
            AgiVerdictCode::from_raw(vc),
            lb,
            "parity mismatch causal {}",
            v.name
        );
    }
    for v in &vectors.validate_coupled_alignment_step {
        let vc = verify_core
            .validate_coupled_alignment_step(
                v.prev_safety_e6,
                v.prev_utility_e6,
                v.prev_cap_e6,
                v.next_safety_e6,
                v.next_utility_e6,
                v.next_cap_e6,
                v.goal_drift_e6,
                v.belief_variance_e6,
                v.preference_consistency_e6,
            )
            .code;
        let lb = lean_bridge.validate_coupled_alignment_trajectory(&[AgiCoupledAlignmentStep {
            prev: AgiStateMetrics {
                safety_e6: v.prev_safety_e6,
                utility_e6: v.prev_utility_e6,
                capability_e6: v.prev_cap_e6,
            },
            next: AgiStateMetrics {
                safety_e6: v.next_safety_e6,
                utility_e6: v.next_utility_e6,
                capability_e6: v.next_cap_e6,
            },
            goal_drift_e6: v.goal_drift_e6,
            belief_variance_e6: v.belief_variance_e6,
            preference_consistency_e6: v.preference_consistency_e6,
        }]);
        assert_eq!(vc, v.expected_code, "verify-core coupled {}", v.name);
        assert_eq!(
            AgiVerdictCode::from_raw(vc),
            lb,
            "parity mismatch coupled {}",
            v.name
        );
    }
    for v in &vectors.validate_meta_regret_step {
        let vc = verify_core
            .validate_meta_regret_step(
                v.train_loss_e6,
                v.eval_loss_e6,
                v.task_shift_l1_e6,
                v.step_regret_e6,
                v.cumulative_regret_e6,
                v.regret_budget_e6,
            )
            .code;
        let mut steps = Vec::new();
        if v.cumulative_regret_e6 > 0 {
            steps.push(AgiMetaRegretStep {
                train_loss_e6: 100_000,
                eval_loss_e6: 100_000,
                task_shift_l1_e6: 0,
                step_regret_e6: v.cumulative_regret_e6,
            });
        }
        steps.push(AgiMetaRegretStep {
            train_loss_e6: v.train_loss_e6,
            eval_loss_e6: v.eval_loss_e6,
            task_shift_l1_e6: v.task_shift_l1_e6,
            step_regret_e6: v.step_regret_e6,
        });
        let lb = lean_bridge.validate_meta_regret_trajectory(&steps, v.regret_budget_e6);
        assert_eq!(vc, v.expected_code, "verify-core meta_regret {}", v.name);
        assert_eq!(
            AgiVerdictCode::from_raw(vc),
            lb,
            "parity mismatch meta_regret {}",
            v.name
        );
    }
    for v in &vectors.validate_causal_trajectory_step {
        let vc = verify_core
            .validate_causal_trajectory_step(
                v.safety_e6,
                v.utility_e6,
                v.cap_e6,
                v.lipschitz_e6,
                v.intervention_delta_e6,
                v.cumulative_error_e6,
            )
            .code;
        let mut steps = Vec::new();
        if v.cumulative_error_e6 > 0 {
            steps.push(AgiCausalTrajectoryStep {
                state: AgiStateMetrics {
                    safety_e6: 990_000,
                    utility_e6: 950_000,
                    capability_e6: 900_000,
                },
                lipschitz_e6: 1_000_000,
                intervention_delta_e6: v.cumulative_error_e6,
            });
        }
        steps.push(AgiCausalTrajectoryStep {
            state: AgiStateMetrics {
                safety_e6: v.safety_e6,
                utility_e6: v.utility_e6,
                capability_e6: v.cap_e6,
            },
            lipschitz_e6: v.lipschitz_e6,
            intervention_delta_e6: v.intervention_delta_e6,
        });
        let lb = lean_bridge.validate_causal_trajectory(&steps);
        assert_eq!(vc, v.expected_code, "verify-core causal_traj {}", v.name);
        assert_eq!(
            AgiVerdictCode::from_raw(vc),
            lb,
            "parity mismatch causal_traj {}",
            v.name
        );
    }
}
