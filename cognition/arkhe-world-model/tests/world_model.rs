use arkhe_cognition_sdk::{CanonicalEncode, Digest32, EvidenceEnvelope, EvidenceReader};
use arkhe_world_model::simulator::{
    simulate_causal, CausalScenario, CausalVariable, Intervention, StructuralEquation,
};
use arkhe_world_model::{simulate, try_simulate};

fn evidence_envelope(seed: &[u8]) -> EvidenceEnvelope {
    EvidenceEnvelope {
        record_hash: Digest32::blake3(b"test:world:rec", seed),
        kind: "arkhe/world-observation/v1".into(),
        subject: Digest32::blake3(b"test:world:sub", seed),
        payload_digest: Digest32::blake3(b"test:world:pay", seed),
        policy_digest: None,
        causal_parents: vec![],
    }
}

#[test]
fn world_model_is_deterministic_state_dependent_and_rejects_malformed() {
    let (f1, w1) = simulate(b"counterfactual-alpha");
    let (f2, w2) = simulate(b"counterfactual-alpha");
    let (f3, w3) = simulate(b"counterfactual-beta");

    assert!(!f1.rejected);
    assert_eq!(f1.scenario_digest, f2.scenario_digest);
    assert_eq!(f1.forecast_digest, f2.forecast_digest);
    assert_eq!(f1.uncertainty_bps, f2.uncertainty_bps);
    assert_eq!(w1.digest(), w2.digest());
    assert_ne!(f1.scenario_digest, f1.forecast_digest);
    assert_ne!(f1.forecast_digest, f3.forecast_digest);
    assert_ne!(w1.digest(), w3.digest());

    // Uncertainty is computed dynamically from graph structure and residuals, not fixed 5000.
    assert_ne!(f1.uncertainty_bps, 5000);
    assert!(f1.uncertainty_bps > 0 && f1.uncertainty_bps < 10_000);
    assert_eq!(w1.module_id, "arkhe-world-model");
    assert_eq!(w1.confidence_bps, Some(10_000 - f1.uncertainty_bps));
    assert_ne!(w1.digest(), Digest32::ZERO);
    assert_eq!(w1.digest(), w1.object_digest());

    // Malformed inputs fail closed.
    let (empty_f, empty_w) = simulate(b"");
    assert!(empty_f.rejected);
    assert_eq!(empty_f.uncertainty_bps, 10_000);
    assert_eq!(empty_w.confidence_bps, None);
    assert!(empty_w
        .uncertainty_note
        .as_deref()
        .unwrap_or("")
        .contains("rejected malformed scenario"));

    let (bad_json_f, _) = simulate(b"{not-valid-json");
    assert!(bad_json_f.rejected);
}

#[test]
fn causal_intervention_severs_confounder_edges_and_reduces_uncertainty_with_evidence() {
    let ev1 = evidence_envelope(b"ev-1");
    let ev2 = evidence_envelope(b"ev-2");
    let ev3 = evidence_envelope(b"ev-3");
    let empty_reader = EvidenceReader::from_snapshot(vec![]).unwrap();
    let rich_reader =
        EvidenceReader::from_snapshot(vec![ev1.clone(), ev2.clone(), ev3.clone()]).unwrap();

    let mut scenario = CausalScenario {
        variables: vec![
            CausalVariable {
                name: "confounder".into(),
                baseline: 15,
                min: 0,
                max: 100,
                equation: None,
            },
            CausalVariable {
                name: "treatment".into(),
                baseline: 30,
                min: 0,
                max: 200,
                equation: Some(StructuralEquation {
                    weights: vec![("confounder".into(), 2)],
                    bias: 0,
                    divisor: 1,
                }),
            },
            CausalVariable {
                name: "outcome".into(),
                baseline: 75,
                min: 0,
                max: 1_000,
                equation: Some(StructuralEquation {
                    weights: vec![("treatment".into(), 3), ("confounder".into(), 1)],
                    bias: 5,
                    divisor: 1,
                }),
            },
        ],
        interventions: vec![Intervention {
            variable: "treatment".into(),
            value: 80,
        }],
        horizon_steps: 2,
        evidence_refs: vec![],
        empirical_residuals_bps: vec![300, 500],
    };

    let (out_no_ev, wer_no_ev) = simulate_causal(&scenario, &empty_reader).unwrap();
    // Baseline: confounder=15, treatment=30, outcome=3*30 + 15 + 5 = 110.
    assert_eq!(out_no_ev.baseline_state["outcome"], 110);
    // Intervened: do(treatment=80), confounder=15, outcome=3*80 + 15 + 5 = 260.
    assert_eq!(out_no_ev.intervened_state["outcome"], 260);
    assert_eq!(out_no_ev.causal_effects["outcome"], 150);
    assert_eq!(out_no_ev.causal_effects["confounder"], 0);
    assert_eq!(wer_no_ev.output_digest, out_no_ev.outcome_digest);

    // Adding verified evidence records from EvidenceReader lowers epistemic uncertainty.
    scenario.evidence_refs = vec![ev1.record_hash, ev2.record_hash, ev3.record_hash];
    let (out_with_ev, wer_with_ev) = simulate_causal(&scenario, &rich_reader).unwrap();
    assert!(out_with_ev.uncertainty_bps < out_no_ev.uncertainty_bps);
    assert_eq!(out_with_ev.verified_evidence_count, 3);
    assert_eq!(wer_with_ev.evidence_refs.len(), 3);

    // Missing evidence reference in snapshot fails closed.
    assert!(simulate_causal(&scenario, &empty_reader).is_err());

    // JSON roundtrip via try_simulate matches simulate_causal.
    let bytes = serde_json::to_vec(&scenario).unwrap();
    let (forecast, outcome_json, _) = try_simulate(&bytes, &rich_reader).unwrap();
    assert!(!forecast.rejected);
    assert_eq!(outcome_json, out_with_ev);
}

#[test]
fn cyclic_and_invalid_causal_graphs_fail_closed() {
    let reader = EvidenceReader::from_snapshot(vec![]).unwrap();
    let cyclic = CausalScenario {
        variables: vec![
            CausalVariable {
                name: "a".into(),
                baseline: 1,
                min: 0,
                max: 10,
                equation: Some(StructuralEquation {
                    weights: vec![("b".into(), 1)],
                    bias: 0,
                    divisor: 1,
                }),
            },
            CausalVariable {
                name: "b".into(),
                baseline: 1,
                min: 0,
                max: 10,
                equation: Some(StructuralEquation {
                    weights: vec![("a".into(), 1)],
                    bias: 0,
                    divisor: 1,
                }),
            },
        ],
        interventions: vec![],
        horizon_steps: 1,
        evidence_refs: vec![],
        empirical_residuals_bps: vec![],
    };
    assert_eq!(
        simulate_causal(&cyclic, &reader).unwrap_err(),
        "causal graph contains a cycle"
    );

    // Zero divisor rejected.
    let bad_div = CausalScenario {
        variables: vec![
            CausalVariable {
                name: "x".into(),
                baseline: 1,
                min: 0,
                max: 10,
                equation: None,
            },
            CausalVariable {
                name: "y".into(),
                baseline: 1,
                min: 0,
                max: 10,
                equation: Some(StructuralEquation {
                    weights: vec![("x".into(), 1)],
                    bias: 0,
                    divisor: 0,
                }),
            },
        ],
        interventions: vec![],
        horizon_steps: 1,
        evidence_refs: vec![],
        empirical_residuals_bps: vec![],
    };
    assert!(simulate_causal(&bad_div, &reader).is_err());
}

#[test]
fn property_monotonic_horizon_never_decreases_structural_uncertainty() {
    let reader = EvidenceReader::from_snapshot(vec![]).unwrap();
    let mut prev_uncertainty = 0u16;
    for horizon in [1u16, 2, 4, 8, 16] {
        let scenario = CausalScenario {
            variables: vec![
                CausalVariable {
                    name: "x".into(),
                    baseline: 10,
                    min: 0,
                    max: 100,
                    equation: None,
                },
                CausalVariable {
                    name: "y".into(),
                    baseline: 10,
                    min: 0,
                    max: 1_000,
                    equation: Some(StructuralEquation {
                        weights: vec![("x".into(), 2)],
                        bias: 0,
                        divisor: 1,
                    }),
                },
            ],
            interventions: vec![Intervention {
                variable: "x".into(),
                value: 20,
            }],
            horizon_steps: horizon,
            evidence_refs: vec![],
            empirical_residuals_bps: vec![200],
        };
        let (out, _) = simulate_causal(&scenario, &reader).unwrap();
        assert!(out.uncertainty_bps >= prev_uncertainty);
        prev_uncertainty = out.uncertainty_bps;
    }
}

#[test]
fn linear_scm_baseline_propagates_interventions_and_rejects_cycles() {
    use arkhe_world_model::{
        CapabilityTier, CausalEdge, CausalGraph, CausalScenario, CausalSimulator, Intervention,
        LinearScmBaselineSimulator, SimulationError,
    };
    use std::collections::BTreeMap;

    let sim = LinearScmBaselineSimulator::new();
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
        intervention_metrics: None,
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
        intervention_metrics: None,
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
        intervention_metrics: None,
    };
    assert_eq!(
        sim.simulate_causal(&cyclic).unwrap_err(),
        SimulationError::CycleDetected
    );
}
