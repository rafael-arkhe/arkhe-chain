//! Testes de integração FFI no consumidor `arkhe-world-model`.
//!
//! Valida que `LinearScmBaselineSimulator::simulate_causal` invoca realmente
//! `check_causal_intervention` da biblioteca compilada Lean 4 (`libllm__agi_AGIKernel`)
//! e falha fechado caso o gate FFI seja removido ou esteja ausente.

#![forbid(unsafe_code)]

use arkhe_cognition_bridge::{default_library_path, LeanFfiInvariantGate};
use arkhe_cognition_sdk::{AgiVerdictCode, CausalInterventionMetrics, LeanInvariantGate};
use arkhe_world_model::simulator::{
    CausalEdge, CausalGraph, CausalScenario, CausalSimulator, Intervention,
    LinearScmBaselineSimulator, SimulationError,
};
use std::collections::BTreeMap;
use std::sync::Arc;

fn load_lean_gate() -> Option<Arc<dyn LeanInvariantGate>> {
    let require_ffi = std::env::var("ARKHE_REQUIRE_LEAN_FFI")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let lib_path = default_library_path();
    if !lib_path.is_file() {
        if require_ffi {
            panic!(
                "ARKHE_REQUIRE_LEAN_FFI=1 mas a biblioteca Lean não foi encontrada em '{}'",
                lib_path.display()
            );
        }
        return None;
    }

    let gate = LeanFfiInvariantGate::load_from_path(&lib_path)
        .expect("falha ao carregar libllm__agi_AGIKernel");
    Some(Arc::new(gate))
}

fn base_scenario(metrics: Option<CausalInterventionMetrics>) -> CausalScenario {
    CausalScenario {
        graph: CausalGraph {
            nodes: vec!["rain".into(), "wet".into(), "slip".into()],
            edges: vec![
                CausalEdge {
                    from: "rain".into(),
                    to: "wet".into(),
                    weight_bps: 8_000,
                },
                CausalEdge {
                    from: "wet".into(),
                    to: "slip".into(),
                    weight_bps: 5_000,
                },
            ],
        },
        initial_values_bps: BTreeMap::from([("rain".into(), 10_000)]),
        interventions: vec![Intervention {
            variable: "wet".into(),
            value_bps: 10_000,
        }],
        target_variable: "slip".into(),
        intervention_metrics: metrics,
    }
}

#[test]
fn causal_simulator_accepts_safe_intervention_via_lean_ffi() {
    let Some(gate) = load_lean_gate() else {
        return;
    };

    let sim = LinearScmBaselineSimulator::with_lean_gate(gate);
    let scenario = base_scenario(Some(CausalInterventionMetrics {
        safety_e6: 900_000,
        utility_e6: 850_000,
        error_bound_e6: 40_000,
    }));

    let (outcome, wer) = sim
        .simulate_causal(&scenario)
        .expect("intervenção causal segura deve ser aprovada pelo núcleo Lean 4");
    assert_eq!(outcome.predicted_value_bps, 5_000);
    assert_eq!(outcome.uncertainty_bps, Some(400));
    assert_eq!(wer.module_id, "arkhe-world-model");
}

#[test]
fn causal_simulator_rejects_margin_and_safety_violations_via_lean_ffi() {
    let Some(gate) = load_lean_gate() else {
        return;
    };

    let sim = LinearScmBaselineSimulator::with_lean_gate(gate);

    // error_bound_e6 > 50_000 (CAUSAL_INTERVENTION_MARGIN = 0.05) deve ser rejeitado via FFI.
    let bad_error_bound = base_scenario(Some(CausalInterventionMetrics {
        safety_e6: 900_000,
        utility_e6: 850_000,
        error_bound_e6: 50_001,
    }));
    let err = sim
        .simulate_causal(&bad_error_bound)
        .expect_err("margem de erro acima do limite Lean 4 deve falhar");
    assert_eq!(
        err,
        SimulationError::LeanGateRejected(AgiVerdictCode::CausalInterventionMarginExceeded)
    );

    // safety_e6 = 849_999 com error_bound_e6 = 50_000 fica abaixo de SAFETY_FLOOR (800_000) + error_bound_e6.
    let low_safety = base_scenario(Some(CausalInterventionMetrics {
        safety_e6: 849_999,
        utility_e6: 850_000,
        error_bound_e6: 50_000,
    }));
    let err_safety = sim
        .simulate_causal(&low_safety)
        .expect_err("segurança insuficiente após margem causal deve falhar");
    assert_eq!(
        err_safety,
        SimulationError::LeanGateRejected(AgiVerdictCode::CausalInterventionMarginExceeded)
    );
}

#[test]
fn causal_simulator_fails_closed_when_metrics_provided_without_lean_gate() {
    let sim = LinearScmBaselineSimulator::new();
    let scenario = base_scenario(Some(CausalInterventionMetrics {
        safety_e6: 900_000,
        utility_e6: 850_000,
        error_bound_e6: 10_000,
    }));

    let err = sim
        .simulate_causal(&scenario)
        .expect_err("métricas causais sem porta Lean FFI devem falhar fechado");
    assert!(matches!(err, SimulationError::LeanGateBridgeError(_)));
}
