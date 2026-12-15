#![allow(dead_code)]

use arkhe_kernel::agi_gate::{AgiAuthorizationMetrics, AgiGateBinding};

pub fn test_agi_gate_binding() -> AgiGateBinding {
    AgiGateBinding::embedded_wasm()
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
