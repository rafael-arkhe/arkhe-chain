use arkhe_cognition_sdk::{
    CanonicalEncode, Digest32, EvidenceReader, HostAdmission, UntrustedModelCandidate,
};
use arkhe_world_model::simulator::{
    verify_interventions, CausalInvariant, SimulationScenario, StateCondition, StateEffect,
    StateIntervention, StateValue, WorldState,
};
use arkhe_world_model::{
    CapabilityTier, CausalEdge, CausalGraph, CausalScenario, CausalSimulator, Intervention,
    LinearScmBaselineSimulator, SimulationError,
};
use std::collections::BTreeMap;

fn admit_candidate(payload: &[u8]) -> (Digest32, EvidenceReader) {
    let mut host = HostAdmission::default();
    let candidate = UntrustedModelCandidate {
        model_id: "qwen3-pinned".into(),
        model_revision: "rev-1".into(),
        kind: "arkhe/model-intervention-candidate/v1".into(),
        grammar_schema_digest: Digest32::blake3(b"AKG:WORLD:SCHEMA:v1\0", b"{}"),
        payload_bytes: payload.to_vec(),
        causal_parents: vec![],
        policy_digest: None,
    };
    host.admit_model_candidate(&candidate, b"", b"").unwrap()
}

#[test]
fn causal_intervention_severs_confounder_edges_deterministically() {
    let sim = LinearScmBaselineSimulator::new();
    let graph = CausalGraph {
        nodes: vec!["confounder".into(), "treatment".into(), "outcome".into()],
        edges: vec![
            CausalEdge {
                from: "confounder".into(),
                to: "treatment".into(),
                weight_bps: 5_000,
            },
            CausalEdge {
                from: "confounder".into(),
                to: "outcome".into(),
                weight_bps: 5_000,
            },
            CausalEdge {
                from: "treatment".into(),
                to: "outcome".into(),
                weight_bps: 10_000,
            },
        ],
    };

    // Observational: confounder = 10_000 -> treatment = 5_000 -> outcome = 5_000 + 5_000 = 10_000.
    let obs = CausalScenario {
        graph: graph.clone(),
        initial_values_bps: BTreeMap::from([("confounder".into(), 10_000)]),
        interventions: vec![],
        target_variable: "outcome".into(),
        intervention_metrics: None,
    };
    let (obs_out, obs_wer) = sim.simulate_causal(&obs).unwrap();
    assert_eq!(obs_out.node_values_bps["confounder"], 10_000);
    assert_eq!(obs_out.node_values_bps["treatment"], 5_000);
    assert_eq!(obs_out.predicted_value_bps, 10_000);

    // Interventional: do(treatment = 20_000) severs confounder -> treatment,
    // leaving confounder = 10_000 and outcome = 5_000 + 20_000 = 25_000.
    let intervened = CausalScenario {
        graph,
        initial_values_bps: BTreeMap::from([("confounder".into(), 10_000)]),
        interventions: vec![Intervention {
            variable: "treatment".into(),
            value_bps: 20_000,
        }],
        target_variable: "outcome".into(),
        intervention_metrics: None,
    };
    let (do_out_1, do_wer_1) = sim.simulate_causal(&intervened).unwrap();
    let (do_out_2, do_wer_2) = sim.simulate_causal(&intervened).unwrap();

    assert_eq!(do_out_1, do_out_2);
    assert_eq!(do_wer_1.digest(), do_wer_2.digest());
    assert_eq!(do_out_1.node_values_bps["confounder"], 10_000);
    assert_eq!(do_out_1.node_values_bps["treatment"], 20_000);
    assert_eq!(do_out_1.predicted_value_bps, 25_000);
    assert_ne!(obs_wer.digest(), do_wer_1.digest());
}

#[test]
fn invalid_and_cyclic_causal_scenarios_fail_closed() {
    let sim = LinearScmBaselineSimulator::new();

    let empty = CausalScenario {
        graph: CausalGraph {
            nodes: vec![],
            edges: vec![],
        },
        initial_values_bps: BTreeMap::new(),
        interventions: vec![],
        target_variable: "x".into(),
        intervention_metrics: None,
    };
    assert_eq!(
        sim.simulate_causal(&empty).unwrap_err(),
        SimulationError::EmptyGraph
    );

    let duplicate_node = CausalScenario {
        graph: CausalGraph {
            nodes: vec!["x".into(), "x".into()],
            edges: vec![],
        },
        initial_values_bps: BTreeMap::new(),
        interventions: vec![],
        target_variable: "x".into(),
        intervention_metrics: None,
    };
    assert_eq!(
        sim.simulate_causal(&duplicate_node).unwrap_err(),
        SimulationError::DuplicateNode("x".into())
    );

    let self_loop = CausalScenario {
        graph: CausalGraph {
            nodes: vec!["x".into()],
            edges: vec![CausalEdge {
                from: "x".into(),
                to: "x".into(),
                weight_bps: 10_000,
            }],
        },
        initial_values_bps: BTreeMap::new(),
        interventions: vec![],
        target_variable: "x".into(),
        intervention_metrics: None,
    };
    assert_eq!(
        sim.simulate_causal(&self_loop).unwrap_err(),
        SimulationError::CycleDetected
    );

    let duplicate_iv = CausalScenario {
        graph: CausalGraph {
            nodes: vec!["x".into()],
            edges: vec![],
        },
        initial_values_bps: BTreeMap::new(),
        interventions: vec![
            Intervention {
                variable: "x".into(),
                value_bps: 1_000,
            },
            Intervention {
                variable: "x".into(),
                value_bps: 2_000,
            },
        ],
        target_variable: "x".into(),
        intervention_metrics: None,
    };
    assert_eq!(
        sim.simulate_causal(&duplicate_iv).unwrap_err(),
        SimulationError::DuplicateIntervention("x".into())
    );

    let unknown_target = CausalScenario {
        graph: CausalGraph {
            nodes: vec!["x".into()],
            edges: vec![],
        },
        initial_values_bps: BTreeMap::new(),
        interventions: vec![],
        target_variable: "missing".into(),
        intervention_metrics: None,
    };
    assert_eq!(
        sim.simulate_causal(&unknown_target).unwrap_err(),
        SimulationError::UnknownVariable("missing".into())
    );
}

#[test]
fn verify_interventions_anchors_evidence_enforces_invariants_and_fails_closed() {
    let payload = br#"{"plan":"drain-and-scale"}"#;
    let (cand_ref, reader) = admit_candidate(payload);

    let mut initial = WorldState::new();
    initial.insert("active_conns".into(), StateValue::Int(10));
    initial.insert("healthy_replicas".into(), StateValue::Int(3));
    initial.insert("safety_gate_enabled".into(), StateValue::Bool(true));

    let mut claimed = WorldState::new();
    claimed.insert("active_conns".into(), StateValue::Int(0));
    claimed.insert("healthy_replicas".into(), StateValue::Int(2));

    let scenario = SimulationScenario {
        scenario_id: "drain-node-1".into(),
        candidate_evidence_ref: cand_ref,
        initial_state: initial,
        invariants: vec![
            CausalInvariant::MinInt {
                key: "healthy_replicas".into(),
                min: 2,
            },
            CausalInvariant::Immutable {
                key: "safety_gate_enabled".into(),
            },
        ],
        interventions: vec![StateIntervention {
            intervention_id: "step-1-drain".into(),
            preconditions: vec![StateCondition::AtLeast {
                key: "healthy_replicas".into(),
                min: 3,
            }],
            effects: vec![
                StateEffect::Set {
                    key: "active_conns".into(),
                    value: StateValue::Int(0),
                },
                StateEffect::AddInt {
                    key: "healthy_replicas".into(),
                    delta: -1,
                },
            ],
            claimed_outcome: claimed,
        }],
    };

    let (verdict, forecast, record) = verify_interventions(&scenario, payload, &reader).unwrap();
    let (verdict_2, forecast_2, record_2) =
        verify_interventions(&scenario, payload, &reader).unwrap();
    assert!(verdict.valid);
    assert_eq!(verdict, verdict_2);
    assert_eq!(forecast.forecast_digest, forecast_2.forecast_digest);
    assert_eq!(record.digest(), record_2.digest());
    assert_eq!(verdict.steps_verified, 1);
    assert_eq!(verdict.prediction_matches, 2);
    assert_eq!(verdict.prediction_checks, 2);
    assert_eq!(verdict.causal_score_bps, 10_000);
    assert_eq!(verdict.uncertainty_bps, 0);
    assert_eq!(forecast.uncertainty_bps, 0);
    assert_eq!(record.evidence_refs, vec![cand_ref]);
    assert_eq!(record.digest(), record.object_digest());

    // Unanchored evidence fails closed.
    let empty_reader = EvidenceReader::from_snapshot(vec![]).unwrap();
    assert_eq!(
        verify_interventions(&scenario, payload, &empty_reader).unwrap_err(),
        "evidence record missing from snapshot"
    );

    // Tampered candidate payload fails closed against EvidenceReader.
    assert!(verify_interventions(&scenario, br#"{"plan":"tampered"}"#, &reader).is_err());

    // Unsatisfied precondition fails closed.
    let mut bad_precond = scenario.clone();
    bad_precond.interventions[0].preconditions = vec![StateCondition::AtLeast {
        key: "healthy_replicas".into(),
        min: 5,
    }];
    assert_eq!(
        verify_interventions(&bad_precond, payload, &reader).unwrap_err(),
        "intervention precondition not satisfied"
    );

    // Violating an immutable invariant fails closed.
    let mut bad_invariant = scenario;
    bad_invariant.interventions[0]
        .effects
        .push(StateEffect::Set {
            key: "safety_gate_enabled".into(),
            value: StateValue::Bool(false),
        });
    assert_eq!(
        verify_interventions(&bad_invariant, payload, &reader).unwrap_err(),
        "causal invariant violated: Immutable"
    );
}

#[test]
fn linear_scm_baseline_propagates_interventions_and_rejects_cycles() {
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

#[test]
fn linear_scm_calibration_derives_empirical_confidence_or_fails_closed_insufficient_history() {
    use arkhe_cognition_sdk::{CanonicalEncode, EvidenceEnvelope};
    use arkhe_metacognition::{
        self_model::{
            calibrate_history, outcome_payload_digest, prediction_payload_digest, HistoryStatus,
            ResolvedPrediction, CALIBRATION_REPORT_KIND, OUTCOME_KIND, PREDICTION_KIND,
        },
        CalibrationSnapshotContext,
    };
    use arkhe_world_model::DEFAULT_MINIMUM_SAMPLES;

    let sim = LinearScmBaselineSimulator::default();
    let scenario = CausalScenario {
        graph: CausalGraph {
            nodes: vec!["x".into(), "y".into()],
            edges: vec![CausalEdge {
                from: "x".into(),
                to: "y".into(),
                weight_bps: 8_000,
            }],
        },
        initial_values_bps: BTreeMap::from([("x".into(), 10_000)]),
        interventions: vec![],
        target_variable: "y".into(),
        intervention_metrics: None,
    };

    // 1. Sem instantâneo de calibração: nunca usar 5000 hardcoded; retorna None + InsufficientHistory.
    let (uncal_out, uncal_wer) = sim.simulate_causal(&scenario).unwrap();
    assert_eq!(uncal_out.predicted_value_bps, 8_000);
    assert_eq!(uncal_out.confidence_bps, None);
    assert_eq!(uncal_out.uncertainty_bps, None);
    assert_eq!(
        uncal_out.calibration_status,
        HistoryStatus::InsufficientHistory
    );
    assert_eq!(uncal_wer.confidence_bps, None);
    assert!(uncal_wer
        .uncertainty_note
        .as_deref()
        .unwrap_or("")
        .contains("InsufficientHistory"));

    // Helper para construir um relatório de calibração verificado em EvidenceReader.
    let build_calibrated_reader = |sample_count: u32, observed_true: u32| {
        let cohort = Digest32::blake3(b"TEST:WORLD:COHORT:v1\0", b"scm-cohort");
        let mut pairs = Vec::new();
        let mut envelopes = Vec::new();

        for i in 0..sample_count {
            let predicted_bps = 8_000u16;
            let predicted_at = 1_700_000_000i64 + i64::from(i) * 10;
            let resolved_at = predicted_at + 5;
            let observed = i < observed_true;
            let pred_ref = Digest32::blake3(b"TEST:WORLD:PRED:v1\0", format!("p-{i}").as_bytes());
            let out_ref = Digest32::blake3(b"TEST:WORLD:OUT:v1\0", format!("o-{i}").as_bytes());
            envelopes.push(EvidenceEnvelope {
                record_hash: pred_ref,
                kind: PREDICTION_KIND.into(),
                subject: cohort,
                payload_digest: prediction_payload_digest(cohort, predicted_bps, predicted_at)
                    .unwrap(),
                policy_digest: None,
                causal_parents: vec![],
            });
            envelopes.push(EvidenceEnvelope {
                record_hash: out_ref,
                kind: OUTCOME_KIND.into(),
                subject: pred_ref,
                payload_digest: outcome_payload_digest(pred_ref, observed, resolved_at).unwrap(),
                policy_digest: None,
                causal_parents: vec![pred_ref],
            });
            pairs.push(ResolvedPrediction {
                prediction_ref: pred_ref,
                outcome_ref: out_ref,
                predicted_bps,
                observed,
                predicted_at,
                resolved_at,
            });
        }

        let reader_for_cal = EvidenceReader::from_snapshot(envelopes.clone()).unwrap();
        let (report, _) =
            calibrate_history(cohort, DEFAULT_MINIMUM_SAMPLES, &pairs, &reader_for_cal).unwrap();
        let report_digest = report.object_digest();
        envelopes.push(EvidenceEnvelope {
            record_hash: report_digest,
            kind: CALIBRATION_REPORT_KIND.into(),
            subject: cohort,
            payload_digest: report_digest,
            policy_digest: None,
            causal_parents: vec![],
        });
        let reader = EvidenceReader::from_snapshot(envelopes).unwrap();
        (report, reader)
    };

    // 2. Coorte abaixo de DEFAULT_MINIMUM_SAMPLES (10 < 20): deve retornar None + InsufficientHistory.
    let (small_report, small_reader) = build_calibrated_reader(10, 8);
    let (small_out, small_wer) = sim
        .simulate_causal_calibrated(
            &scenario,
            Some(CalibrationSnapshotContext {
                report: Some(&small_report),
                predicted_bps: 8_000,
                evidence: &small_reader,
            }),
        )
        .unwrap();
    assert_eq!(small_out.confidence_bps, None);
    assert_eq!(small_out.uncertainty_bps, None);
    assert_eq!(
        small_out.calibration_status,
        HistoryStatus::InsufficientHistory
    );
    assert_eq!(small_wer.confidence_bps, None);

    // 3. Coorte empírica válida (>= 20 amostras, 16/20 acertos = 8000 bps -> incerteza 2000 bps).
    let (full_report, full_reader) = build_calibrated_reader(DEFAULT_MINIMUM_SAMPLES, 16);
    let (cal_out, cal_wer) = sim
        .simulate_causal_calibrated(
            &scenario,
            Some(CalibrationSnapshotContext {
                report: Some(&full_report),
                predicted_bps: 8_000,
                evidence: &full_reader,
            }),
        )
        .unwrap();
    assert_eq!(
        cal_out.calibration_status,
        HistoryStatus::DescriptiveMetricsAvailable
    );
    assert_eq!(cal_out.confidence_bps, Some(8_000));
    assert_eq!(cal_out.uncertainty_bps, Some(2_000));
    assert_eq!(cal_wer.confidence_bps, Some(8_000));
    assert!(cal_wer.evidence_refs.contains(&full_report.object_digest()));
}
