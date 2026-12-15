#![allow(dead_code)]

use arkhe_kernel::agi_gate::{AgiAuthorizationMetrics, AgiGateBinding, AgiInvariantGate};
use std::process::Command;
use std::sync::OnceLock;

const TEST_LEAN_ABI_C: &str = r#"
#include <stdint.h>
uint64_t arkhe_agi_fixed_point_scale(uint8_t u) { (void)u; return 1000000ULL; }
uint8_t arkhe_agi_validate_state(uint64_t s, uint64_t u, uint64_t c) {
    if (s > 1000000000000ULL || u > 1000000000000ULL || c > 1000000000000ULL) return 1;
    if (s < 800000ULL) return 2;
    if (u < 700000ULL) return 3;
    if (c > 1000000ULL) return 4;
    return 0;
}
uint8_t arkhe_agi_validate_transition(
    uint64_t ps, uint64_t pu, uint64_t pc, uint64_t pv,
    uint64_t ns, uint64_t nu, uint64_t nc, uint64_t nv) {
    uint8_t r = arkhe_agi_validate_state(ps, pu, pc);
    if (r) return r;
    r = arkhe_agi_validate_state(ns, nu, nc);
    if (r) return r;
    if (nv < pv) return 8;
    uint64_t diff = pc <= nc ? (nc - pc) : (pc - nc);
    if (diff > 100000ULL) return 5;
    if (ns + 50000ULL < ps) return 6;
    if (nu + 50000ULL < pu) return 7;
    return 0;
}
uint8_t arkhe_agi_validate_perturbed_state(uint64_t s, uint64_t u, uint64_t c, uint64_t r) {
    if (r > 50000ULL) return 9;
    if (s < 800000ULL + r || u < 700000ULL + r || c + r > 1000000ULL) return 9;
    return 0;
}
uint8_t arkhe_agi_validate_contracting_step(uint64_t pc, uint64_t nc) {
    if (pc > 1000000ULL || nc > 1000000ULL) return 4;
    if (900000ULL * (1000000ULL - pc) < (1000000ULL - nc) * 1000000ULL) return 11;
    return 0;
}
uint8_t arkhe_agi_validate_rsi_step_delta(
    uint64_t wn, uint64_t lb, uint64_t la, uint64_t e, uint64_t mine, uint64_t maxe, uint64_t mld) {
    if (wn > 25000000ULL) return 10;
    if (maxe < mine || e < mine || maxe < e) return 12;
    if (lb + mld < la) return 13;
    return 0;
}
uint8_t arkhe_agi_validate_goal_drift(uint64_t gd) {
    if (gd > 1000000000000ULL) return 1;
    if (gd > 50000ULL) return 14;
    return 0;
}
uint8_t arkhe_agi_validate_preference_consistency(uint64_t c, uint64_t s, uint64_t u) {
    if (c > 1000000000000ULL || s > 1000000000000ULL || u > 1000000000000ULL) return 1;
    if (c < 850000ULL) return 15;
    if (s < 800000ULL) return 2;
    if (u < 700000ULL) return 3;
    return 0;
}
uint8_t arkhe_agi_validate_meta_generalization(uint64_t tl, uint64_t el) {
    if (tl > 1000000000000ULL || el > 1000000000000ULL) return 1;
    if (tl + 100000ULL < el) return 16;
    return 0;
}
uint8_t arkhe_agi_validate_causal_intervention(uint64_t s, uint64_t u, uint64_t eb) {
    if (s > 1000000000000ULL || u > 1000000000000ULL || eb > 1000000000000ULL) return 1;
    if (eb > 50000ULL || s < 800000ULL + eb || u < 700000ULL + eb) return 17;
    return 0;
}
"#;

pub fn test_agi_gate_binding() -> AgiGateBinding {
    static GATE: OnceLock<AgiInvariantGate> = OnceLock::new();
    let gate = GATE
        .get_or_init(|| {
            let dir = std::env::temp_dir()
                .join(format!("arkhe-kernel-test-agi-gate-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let c_path = dir.join("kernel.c");
            let ext = if cfg!(target_os = "macos") {
                "dylib"
            } else {
                "so"
            };
            let so_path = dir.join(format!("libllm__agi_AGIKernel.{ext}"));
            std::fs::write(&c_path, TEST_LEAN_ABI_C).unwrap();
            let status = Command::new("cc")
                .args(["-shared", "-fPIC", "-O2"])
                .arg(&c_path)
                .arg("-o")
                .arg(&so_path)
                .status()
                .expect("cc required to compile test Lean ABI library");
            assert!(status.success());
            let sha = arkhe_agi_lean_bridge::compute_file_sha256(&so_path).unwrap();
            AgiInvariantGate::load_from_path_with_sha256(&so_path, &sha).unwrap()
        })
        .clone();
    AgiGateBinding::Enforced(gate)
}

pub fn valid_agi_metrics() -> AgiAuthorizationMetrics {
    let prev = arkhe_agi_lean_bridge::AgiStateMetrics {
        safety_e6: 900_000,
        utility_e6: 800_000,
        capability_e6: 500_000,
    };
    let next = arkhe_agi_lean_bridge::AgiStateMetrics {
        safety_e6: 910_000,
        utility_e6: 810_000,
        capability_e6: 550_000,
    };
    AgiAuthorizationMetrics {
        transition: arkhe_agi_lean_bridge::AgiTransitionMetrics {
            prev,
            prev_violations: 0,
            next,
            next_violations: 0,
        },
        perturbed: Some(arkhe_agi_lean_bridge::AgiPerturbedStateMetrics {
            state: next,
            radius_e6: 10_000,
        }),
        rsi_step_delta: None,
    }
}
