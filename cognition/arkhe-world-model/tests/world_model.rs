use arkhe_cognition_sdk::{CanonicalEncode, Digest32};
use arkhe_world_model::simulate;

#[test]
fn world_model_is_deterministic_uncalibrated_and_declares_reference_scope() {
    let (f1, w1) = simulate(b"counterfactual-alpha");
    let (f2, w2) = simulate(b"counterfactual-alpha");
    let (f3, w3) = simulate(b"counterfactual-beta");

    assert_eq!(f1.scenario_digest, f2.scenario_digest);
    assert_eq!(f1.forecast_digest, f2.forecast_digest);
    assert_eq!(w1.digest(), w2.digest());
    assert_ne!(f1.scenario_digest, f1.forecast_digest);
    assert_ne!(f1.forecast_digest, f3.forecast_digest);
    assert_ne!(w1.digest(), w3.digest());

    assert_eq!(f1.uncertainty_bps, 5000);
    assert_eq!(w1.module_id, "arkhe-world-model");
    assert_eq!(w1.confidence_bps, Some(5000));
    assert!(w1
        .uncertainty_note
        .as_deref()
        .unwrap_or("")
        .contains("causal validity not demonstrated"));
    assert!(w1.evidence_refs.is_empty());
    assert_ne!(w1.digest(), Digest32::ZERO);
    assert_eq!(w1.digest(), w1.object_digest());
}

#[test]
fn linear_scm_baseline_propagates_interventions_and_rejects_cycles() {
    use arkhe_world_model::{
        CapabilityTier, CausalEdge, CausalGraph, CausalScenario, CausalSimulator, Intervention,
        LinearScmBaselineSimulator, SimulationError,
    };
    use std::collections::BTreeMap;

    let sim = LinearScmBaselineSimulator;
    assert_eq!(sim.capability_tier(), CapabilityTier::BaselineDeterministic);

    // Graph: rain -> wet -> slip; intervention do(wet = 10_000) severs rain -> wet.
    let graph = CausalGraph {
        nodes: vec!["rain".into(), "wet".into(), "slip".into()],
        edges: vec![
            CausalEdge {
                from: "rain".into(),
                to: "wet".into(),
                weight_bps: 8000,
            },
            CausalEdge {
                from: "wet".into(),
                to: "slip".into(),
                weight_bps: 5000,
            },
        ],
    };

    let obs_scenario = CausalScenario {
        graph: graph.clone(),
        initial_values_bps: BTreeMap::from([("rain".into(), 10_000)]),
        interventions: vec![],
        target_variable: "slip".into(),
    };
    let (obs_out, obs_wer) = sim.simulate_causal(&obs_scenario).unwrap();
    // rain = 10_000 -> wet = 8_000 -> slip = 4_000
    assert_eq!(obs_out.predicted_value_bps, 4000);
    assert_eq!(obs_out.topological_order, vec!["rain", "wet", "slip"]);
    assert_eq!(obs_wer.confidence_bps, None);
    assert!(obs_wer
        .uncertainty_note
        .as_deref()
        .unwrap_or("")
        .contains("not demonstrated"));

    let do_scenario = CausalScenario {
        graph,
        initial_values_bps: BTreeMap::from([("rain".into(), 0)]),
        interventions: vec![Intervention {
            variable: "wet".into(),
            value_bps: 10_000,
        }],
        target_variable: "slip".into(),
    };
    let (do_out, do_wer) = sim.simulate_causal(&do_scenario).unwrap();
    // do(wet = 10_000) -> slip = 5_000
    assert_eq!(do_out.predicted_value_bps, 5000);
    assert_ne!(obs_out.forecast_digest, do_out.forecast_digest);
    assert_eq!(do_wer.digest(), do_wer.object_digest());

    // Cyclic graph must fail closed.
    let cyclic = CausalScenario {
        graph: CausalGraph {
            nodes: vec!["a".into(), "b".into()],
            edges: vec![
                CausalEdge {
                    from: "a".into(),
                    to: "b".into(),
                    weight_bps: 5000,
                },
                CausalEdge {
                    from: "b".into(),
                    to: "a".into(),
                    weight_bps: 5000,
                },
            ],
        },
        initial_values_bps: BTreeMap::new(),
        interventions: vec![],
        target_variable: "b".into(),
    };
    assert_eq!(
        sim.simulate_causal(&cyclic).unwrap_err(),
        SimulationError::CycleDetected
    );
}
