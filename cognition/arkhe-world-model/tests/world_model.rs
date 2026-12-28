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

#[test]
fn backdoor_and_d_separation_reject_unblocked_confounder_and_collider_bias_fail_closed() {
    use arkhe_world_model::{is_d_separated, verify_backdoor_adjustment, AACA_CAUSAL_ALGORITHM_ID};
    use std::collections::BTreeSet;

    // 1. Confundidor clássico: confounder -> treatment, confounder -> outcome, treatment -> outcome.
    let confounded = CausalGraph {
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

    let empty_z = BTreeSet::new();
    let confounder_z = BTreeSet::from(["confounder".to_string()]);

    // No grafo completo, treatment -> outcome mantém ambos dependentes mesmo condicionando no confundidor.
    assert!(!is_d_separated(&confounded, "treatment", "outcome", &empty_z).unwrap());
    assert!(!is_d_separated(&confounded, "treatment", "outcome", &confounder_z).unwrap());

    // Sem ajustar para `confounder`, existe caminho backdoor aberto -> rejeita fail-closed.
    assert_eq!(
        verify_backdoor_adjustment(&confounded, "treatment", "outcome", &empty_z).unwrap_err(),
        SimulationError::BackdoorPathUnblocked {
            treatment: "treatment".into(),
            outcome: "outcome".into(),
        }
    );

    // Ajustando para `confounder`, o critério backdoor é satisfeito com metadados A17.
    let valid_backdoor =
        verify_backdoor_adjustment(&confounded, "treatment", "outcome", &confounder_z).unwrap();
    assert!(valid_backdoor.d_separated_in_mutilated_graph);
    assert_eq!(valid_backdoor.adjustment_set, confounder_z);
    assert_eq!(
        valid_backdoor.algorithm_card.algorithm_id,
        AACA_CAUSAL_ALGORITHM_ID
    );
    assert!(!valid_backdoor.algorithm_card.problem_class.is_empty());
    assert!(!valid_backdoor.algorithm_card.inductive_bias.is_empty());

    // 2. Estrutura de colisor (V-structure) e descendente de colisor:
    // treatment -> collider <- outcome, collider -> collider_desc.
    let collider_graph = CausalGraph {
        nodes: vec![
            "treatment".into(),
            "outcome".into(),
            "collider".into(),
            "collider_desc".into(),
        ],
        edges: vec![
            CausalEdge {
                from: "treatment".into(),
                to: "collider".into(),
                weight_bps: 5_000,
            },
            CausalEdge {
                from: "outcome".into(),
                to: "collider".into(),
                weight_bps: 5_000,
            },
            CausalEdge {
                from: "collider".into(),
                to: "collider_desc".into(),
                weight_bps: 5_000,
            },
        ],
    };

    // Sem condicionar no colisor, treatment e outcome são d-separados.
    assert!(is_d_separated(&collider_graph, "treatment", "outcome", &empty_z).unwrap());
    // Condicionar no colisor ou em seu descendente abre o caminho (viés de seleção).
    let collider_z = BTreeSet::from(["collider".to_string()]);
    let collider_desc_z = BTreeSet::from(["collider_desc".to_string()]);
    assert!(!is_d_separated(&collider_graph, "treatment", "outcome", &collider_z).unwrap());
    assert!(!is_d_separated(&collider_graph, "treatment", "outcome", &collider_desc_z).unwrap());

    // Condicionar em colisor descendente de treatment deve falhar fechado com ColliderSelectionBias.
    assert!(matches!(
        verify_backdoor_adjustment(&collider_graph, "treatment", "outcome", &collider_z),
        Err(SimulationError::ColliderSelectionBias { ref variable, .. }) if variable == "collider"
    ));
    assert!(matches!(
        verify_backdoor_adjustment(&collider_graph, "treatment", "outcome", &collider_desc_z),
        Err(SimulationError::ColliderSelectionBias { ref variable, .. }) if variable == "collider_desc"
    ));

    // 3. M-bias (colisor NÃO descendente de treatment):
    // u1 -> treatment, u1 -> m_collider, u2 -> m_collider, u2 -> outcome, treatment -> outcome.
    let m_bias = CausalGraph {
        nodes: vec![
            "u1".into(),
            "u2".into(),
            "m_collider".into(),
            "treatment".into(),
            "outcome".into(),
        ],
        edges: vec![
            CausalEdge {
                from: "u1".into(),
                to: "treatment".into(),
                weight_bps: 5_000,
            },
            CausalEdge {
                from: "u1".into(),
                to: "m_collider".into(),
                weight_bps: 5_000,
            },
            CausalEdge {
                from: "u2".into(),
                to: "m_collider".into(),
                weight_bps: 5_000,
            },
            CausalEdge {
                from: "u2".into(),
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

    // Com conjunto vazio, o colisor m_collider bloqueia o caminho backdoor -> válido!
    assert!(verify_backdoor_adjustment(&m_bias, "treatment", "outcome", &empty_z).is_ok());

    // Condicionar em m_collider abre o caminho M-bias -> rejeita fail-closed como ColliderSelectionBias!
    let m_z = BTreeSet::from(["m_collider".to_string()]);
    assert!(matches!(
        verify_backdoor_adjustment(&m_bias, "treatment", "outcome", &m_z),
        Err(SimulationError::ColliderSelectionBias { ref variable, .. }) if variable == "m_collider"
    ));

    // Condicionar em {m_collider, u1} volta a bloquear o caminho aberto -> válido.
    let m_and_u1_z = BTreeSet::from(["m_collider".to_string(), "u1".to_string()]);
    assert!(verify_backdoor_adjustment(&m_bias, "treatment", "outcome", &m_and_u1_z).is_ok());
}

#[test]
fn epistemic_state_derives_from_calibration_and_proof_artifacts_only() {
    use arkhe_cognition_sdk::{
        CanonicalEncode, EvidenceEnvelope, FormalInvariantProofRef, InvariantBackendId,
    };
    use arkhe_metacognition::{
        self_model::{
            calibrate_history, outcome_payload_digest, prediction_payload_digest, HistoryStatus,
            ResolvedPrediction, CALIBRATION_REPORT_KIND, OUTCOME_KIND, PREDICTION_KIND,
        },
        CalibrationSnapshotContext,
    };
    use arkhe_world_model::{
        CausalAlgorithmCardMetadata, DerivedEpistemicState, EpistemicTier,
        AACA_CAUSAL_ALGORITHM_ID, DEFAULT_MINIMUM_SAMPLES,
    };

    // 1. Metadados AlgorithmCard (AACA-I8) rejeitam campos vazios ou algorithm_id inválido fail-closed.
    let empty_bias = CausalAlgorithmCardMetadata {
        algorithm_id: AACA_CAUSAL_ALGORITHM_ID.into(),
        problem_class: "linear-scm-dag-backdoor-intervention".into(),
        inductive_bias: "   ".into(),
    };
    assert!(matches!(
        LinearScmBaselineSimulator::with_algorithm_card(empty_bias),
        Err(SimulationError::MissingAlgorithmCardMetadata(_))
    ));

    let wrong_id = CausalAlgorithmCardMetadata {
        algorithm_id: "A99".into(),
        problem_class: "linear-scm-dag-backdoor-intervention".into(),
        inductive_bias: "acyclic-linear-scm".into(),
    };
    assert!(matches!(
        LinearScmBaselineSimulator::with_algorithm_card(wrong_id),
        Err(SimulationError::MissingAlgorithmCardMetadata(_))
    ));

    // 2. Derivação epistêmica direta (AACA-I9): prova forjada/obsoleta nunca promove o estado.
    let forged_proof = FormalInvariantProofRef {
        params_digest: Digest32::ZERO,
        abi_version: 0,
        verdict_code: 0,
        backend_id: InvariantBackendId::VerifyCore,
        check_kind: "validate_causal_intervention".into(),
    };
    let uncal_forged = DerivedEpistemicState::derive(
        HistoryStatus::InsufficientHistory,
        None,
        Some(&forged_proof),
    );
    assert_eq!(uncal_forged.tier(), EpistemicTier::Unverified);
    assert!(!uncal_forged.has_valid_formal_proof());
    assert!(!uncal_forged.is_calibrated());

    let cal_no_proof = DerivedEpistemicState::derive(
        HistoryStatus::DescriptiveMetricsAvailable,
        Some(8_500),
        None,
    );
    assert_eq!(cal_no_proof.tier(), EpistemicTier::EmpiricallyCalibrated);
    assert!(cal_no_proof.is_calibrated());
    assert!(!cal_no_proof.has_valid_formal_proof());

    // Sem confidence_bps, mesmo com status DescriptiveMetricsAvailable, não promove para calibrado.
    let missing_conf =
        DerivedEpistemicState::derive(HistoryStatus::DescriptiveMetricsAvailable, None, None);
    assert_eq!(missing_conf.tier(), EpistemicTier::Unverified);
    assert!(!missing_conf.is_calibrated());

    // 3. Integração real com LinearScmBaselineSimulator:
    //    - sem calibração -> FormallyCheckedUncalibrated (tem prova formal real do VerifyCoreBackend)
    //    - com calibração real (>= 20 amostras) -> CalibratedAndFormallyVerified
    let sim = LinearScmBaselineSimulator::new();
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

    let (uncal_out, uncal_wer) = sim.simulate_causal(&scenario).unwrap();
    assert_eq!(
        uncal_out.algorithm_card.algorithm_id,
        AACA_CAUSAL_ALGORITHM_ID
    );
    assert_eq!(
        uncal_out.epistemic_state.tier(),
        EpistemicTier::FormallyCheckedUncalibrated
    );
    assert!(!uncal_out.epistemic_state.is_calibrated());
    assert!(uncal_out.epistemic_state.has_valid_formal_proof());
    assert_eq!(
        uncal_out.epistemic_state.formal_proof_params_digest(),
        uncal_wer
            .formal_invariant_proof
            .as_ref()
            .map(|p| p.params_digest)
    );

    // Constrói coorte calibrada real com DEFAULT_MINIMUM_SAMPLES amostras.
    let cohort = Digest32::blake3(b"TEST:WORLD:AACA:COHORT:v1\0", b"scm-aaca-cohort");
    let mut pairs = Vec::new();
    let mut envelopes = Vec::new();
    for i in 0..DEFAULT_MINIMUM_SAMPLES {
        let predicted_bps = 8_000u16;
        let predicted_at = 1_700_000_000i64 + i64::from(i) * 10;
        let resolved_at = predicted_at + 5;
        let observed = i < 16;
        let pred_ref = Digest32::blake3(b"TEST:WORLD:AACA:PRED:v1\0", format!("p-{i}").as_bytes());
        let out_ref = Digest32::blake3(b"TEST:WORLD:AACA:OUT:v1\0", format!("o-{i}").as_bytes());
        envelopes.push(EvidenceEnvelope {
            record_hash: pred_ref,
            kind: PREDICTION_KIND.into(),
            subject: cohort,
            payload_digest: prediction_payload_digest(cohort, predicted_bps, predicted_at).unwrap(),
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
    let full_reader = EvidenceReader::from_snapshot(envelopes).unwrap();

    let (cal_out, cal_wer) = sim
        .simulate_causal_calibrated(
            &scenario,
            Some(CalibrationSnapshotContext {
                report: Some(&report),
                predicted_bps: 8_000,
                evidence: &full_reader,
            }),
        )
        .unwrap();
    assert_eq!(
        cal_out.epistemic_state.tier(),
        EpistemicTier::CalibratedAndFormallyVerified
    );
    assert!(cal_out.epistemic_state.is_calibrated());
    assert!(cal_out.epistemic_state.has_valid_formal_proof());
    assert_eq!(
        cal_out.epistemic_state.formal_proof_params_digest(),
        cal_wer
            .formal_invariant_proof
            .as_ref()
            .map(|p| p.params_digest)
    );
}

#[test]
fn rejects_unknown_fields_in_causal_and_simulation_scenarios() {
    // 1. CausalScenario com campo extra desconhecido na raiz.
    let causal_root_unknown = serde_json::json!({
        "graph": {
            "nodes": ["x", "y"],
            "edges": [{"from": "x", "to": "y", "weight_bps": 10_000}]
        },
        "initial_values_bps": {"x": 10_000},
        "interventions": [{"variable": "x", "value_bps": 20_000}],
        "target_variable": "y",
        "unexpected_root_field": true
    });
    let err_root: serde_json::Error = serde_json::from_value::<CausalScenario>(causal_root_unknown)
        .expect_err("CausalScenario deve rejeitar campo desconhecido na raiz");
    assert!(
        err_root.to_string().contains("unknown field"),
        "erro esperado de campo desconhecido, obteve: {err_root}"
    );

    // 2. CausalScenario com campo extra desconhecido em `graph` e em `graph.edges`.
    let causal_graph_unknown = serde_json::json!({
        "graph": {
            "nodes": ["x", "y"],
            "edges": [{"from": "x", "to": "y", "weight_bps": 10_000}],
            "unexpected_graph_field": "injected"
        },
        "initial_values_bps": {"x": 10_000},
        "interventions": [],
        "target_variable": "y"
    });
    let err_graph: serde_json::Error =
        serde_json::from_value::<CausalScenario>(causal_graph_unknown)
            .expect_err("CausalGraph deve rejeitar campo desconhecido");
    assert!(
        err_graph.to_string().contains("unknown field"),
        "erro esperado de campo desconhecido em graph, obteve: {err_graph}"
    );

    let causal_edge_unknown = serde_json::json!({
        "graph": {
            "nodes": ["x", "y"],
            "edges": [{"from": "x", "to": "y", "weight_bps": 10_000, "extra_edge": 1}]
        },
        "initial_values_bps": {"x": 10_000},
        "interventions": [],
        "target_variable": "y"
    });
    assert!(
        serde_json::from_value::<CausalScenario>(causal_edge_unknown).is_err(),
        "CausalEdge deve rejeitar campo desconhecido"
    );

    // 3. CausalScenario com campo extra desconhecido em `interventions`.
    let causal_intervention_unknown = serde_json::json!({
        "graph": {
            "nodes": ["x", "y"],
            "edges": [{"from": "x", "to": "y", "weight_bps": 10_000}]
        },
        "initial_values_bps": {"x": 10_000},
        "interventions": [{"variable": "x", "value_bps": 20_000, "extra_iv": 42}],
        "target_variable": "y"
    });
    let err_iv: serde_json::Error =
        serde_json::from_value::<CausalScenario>(causal_intervention_unknown)
            .expect_err("Intervention deve rejeitar campo desconhecido");
    assert!(
        err_iv.to_string().contains("unknown field"),
        "erro esperado de campo desconhecido em interventions, obteve: {err_iv}"
    );

    // 4. SimulationScenario com campo extra desconhecido na raiz e em `interventions`.
    let valid_sim = SimulationScenario {
        scenario_id: "sim-deny-unknown".into(),
        candidate_evidence_ref: Digest32::ZERO,
        initial_state: BTreeMap::from([("replicas".into(), StateValue::Int(3))]),
        invariants: vec![CausalInvariant::MinInt {
            key: "replicas".into(),
            min: 1,
        }],
        interventions: vec![StateIntervention {
            intervention_id: "iv-1".into(),
            preconditions: vec![StateCondition::AtLeast {
                key: "replicas".into(),
                min: 2,
            }],
            effects: vec![StateEffect::AddInt {
                key: "replicas".into(),
                delta: -1,
            }],
            claimed_outcome: BTreeMap::from([("replicas".into(), StateValue::Int(2))]),
        }],
    };
    let mut sim_root_unknown =
        serde_json::to_value(&valid_sim).expect("serializar SimulationScenario válido");
    sim_root_unknown
        .as_object_mut()
        .expect("objeto raiz esperado")
        .insert("unexpected_sim_root".into(), serde_json::json!(123));
    let err_sim_root: serde_json::Error =
        serde_json::from_value::<SimulationScenario>(sim_root_unknown)
            .expect_err("SimulationScenario deve rejeitar campo desconhecido na raiz");
    assert!(
        err_sim_root.to_string().contains("unknown field"),
        "erro esperado de campo desconhecido na raiz de SimulationScenario, obteve: {err_sim_root}"
    );

    let mut sim_iv_unknown =
        serde_json::to_value(&valid_sim).expect("serializar SimulationScenario válido");
    sim_iv_unknown["interventions"][0]
        .as_object_mut()
        .expect("objeto de intervenção esperado")
        .insert("unexpected_iv_field".into(), serde_json::json!("bad"));
    let err_sim_iv: serde_json::Error =
        serde_json::from_value::<SimulationScenario>(sim_iv_unknown)
            .expect_err("StateIntervention deve rejeitar campo desconhecido");
    assert!(
        err_sim_iv.to_string().contains("unknown field"),
        "erro esperado de campo desconhecido em StateIntervention, obteve: {err_sim_iv}"
    );
}

#[test]
fn causal_similarity_two_pointers_matches_edge_cases_and_preserves_order_invariance() {
    use arkhe_world_model::{CausalMechanismSignature, CausalTaskEmbedding};
    use std::collections::BTreeSet;

    // 1. Grafos sem arestas: similaridade por Jaccard das variáveis causais.
    let no_edges_ab = CausalTaskEmbedding::from_causal_graph(
        "no-edges-ab",
        &CausalGraph {
            nodes: vec!["A".into(), "B".into()],
            edges: vec![],
        },
        vec![],
    )
    .expect("embedding sem arestas válido");
    let no_edges_bc = CausalTaskEmbedding::from_causal_graph(
        "no-edges-bc",
        &CausalGraph {
            nodes: vec!["B".into(), "C".into()],
            edges: vec![],
        },
        vec![],
    )
    .expect("embedding sem arestas válido");
    assert_eq!(no_edges_ab.causal_similarity_bps(&no_edges_ab), 10_000);
    // Interseção {B} (1) / União {A, B, C} (3) => 3_333 bps.
    assert_eq!(no_edges_ab.causal_similarity_bps(&no_edges_bc), 3_333);

    let empty_vars = CausalTaskEmbedding {
        task_id: "empty-vars".into(),
        causal_variables: BTreeSet::new(),
        mechanisms: vec![],
        feature_signature_bps: vec![],
        causal_graph_digest: Digest32::ZERO,
        embedding_digest: Digest32::ZERO,
    };
    assert_eq!(empty_vars.causal_similarity_bps(&empty_vars), 0);

    // 2. Sinais opostos e arestas disjuntas -> similaridade 0.
    let pos_ab = CausalTaskEmbedding::from_causal_graph(
        "pos-ab",
        &CausalGraph {
            nodes: vec!["A".into(), "B".into()],
            edges: vec![CausalEdge {
                from: "A".into(),
                to: "B".into(),
                weight_bps: 8_000,
            }],
        },
        vec![],
    )
    .expect("embedding positivo válido");
    let neg_ab = CausalTaskEmbedding::from_causal_graph(
        "neg-ab",
        &CausalGraph {
            nodes: vec!["A".into(), "B".into()],
            edges: vec![CausalEdge {
                from: "A".into(),
                to: "B".into(),
                weight_bps: -8_000,
            }],
        },
        vec![],
    )
    .expect("embedding negativo válido");
    let disjoint_cd = CausalTaskEmbedding::from_causal_graph(
        "disjoint-cd",
        &CausalGraph {
            nodes: vec!["C".into(), "D".into()],
            edges: vec![CausalEdge {
                from: "C".into(),
                to: "D".into(),
                weight_bps: 8_000,
            }],
        },
        vec![],
    )
    .expect("embedding disjunto válido");
    assert_eq!(pos_ab.causal_similarity_bps(&neg_ab), 0);
    assert_eq!(pos_ab.causal_similarity_bps(&disjoint_cd), 0);
    assert_eq!(pos_ab.causal_similarity_bps(&no_edges_ab), 0);

    // 3. Pesos idênticos, divergentes e união parcial (caminho canônico Two Pointers).
    let base_multi = CausalTaskEmbedding::from_causal_graph(
        "multi-base",
        &CausalGraph {
            nodes: vec!["A".into(), "B".into(), "C".into(), "D".into()],
            edges: vec![
                CausalEdge {
                    from: "A".into(),
                    to: "B".into(),
                    weight_bps: 10_000,
                },
                CausalEdge {
                    from: "B".into(),
                    to: "C".into(),
                    weight_bps: 6_000,
                },
                CausalEdge {
                    from: "C".into(),
                    to: "D".into(),
                    weight_bps: 4_000,
                },
            ],
        },
        vec![],
    )
    .expect("embedding multi-aresta válido");
    let shifted_multi = CausalTaskEmbedding::from_causal_graph(
        "multi-shifted",
        &CausalGraph {
            nodes: vec!["A".into(), "B".into(), "C".into(), "E".into()],
            edges: vec![
                CausalEdge {
                    from: "A".into(),
                    to: "B".into(),
                    weight_bps: 10_000, // idêntico -> 10_000
                },
                CausalEdge {
                    from: "B".into(),
                    to: "C".into(),
                    weight_bps: 2_000, // diff=4_000, denom=10_000 -> sim=6_000
                },
                CausalEdge {
                    from: "B".into(),
                    to: "E".into(),
                    weight_bps: 5_000, // apenas no segundo -> 0
                },
            ],
        },
        vec![],
    )
    .expect("embedding deslocado válido");
    // União de 4 arestas: A->B (10_000), B->C (6_000), B->E (0), C->D (0) => 16_000 / 4 = 4_000.
    assert_eq!(base_multi.causal_similarity_bps(&base_multi), 10_000);
    assert_eq!(base_multi.causal_similarity_bps(&shifted_multi), 4_000);
    assert_eq!(shifted_multi.causal_similarity_bps(&base_multi), 4_000);

    // 4. Ordem não canônica em construção manual: causal_similarity_bps preserva invariância de ordem
    // e verify_integrity rejeita com mechanisms_canonical_order.
    let mut unordered = shifted_multi.clone();
    unordered.mechanisms.reverse();
    assert_eq!(base_multi.causal_similarity_bps(&unordered), 4_000);
    assert_eq!(unordered.causal_similarity_bps(&base_multi), 4_000);
    assert_eq!(
        unordered.verify_integrity(),
        Err(SimulationError::MissingAlgorithmCardMetadata(
            "mechanisms_canonical_order".into()
        ))
    );

    // 5. Duplicata de (from, to) em construção manual: fallback determinístico (último peso vence)
    // e verify_integrity rejeita com DuplicateMechanismEdge.
    let mut dup_sorted = pos_ab.clone();
    dup_sorted.mechanisms = vec![
        CausalMechanismSignature {
            from: "A".into(),
            to: "B".into(),
            weight_bps: -8_000,
        },
        CausalMechanismSignature {
            from: "A".into(),
            to: "B".into(),
            weight_bps: 8_000,
        },
    ];
    assert_eq!(pos_ab.causal_similarity_bps(&dup_sorted), 10_000);
    assert_eq!(
        dup_sorted.verify_integrity(),
        Err(SimulationError::DuplicateMechanismEdge {
            from: "A".into(),
            to: "B".into(),
        })
    );

    // Duplicata seguida de elemento fora de ordem preserva precedência de mechanisms_canonical_order.
    let mut dup_and_unordered = dup_sorted.clone();
    dup_and_unordered.mechanisms.push(CausalMechanismSignature {
        from: "A".into(),
        to: "A".into(),
        weight_bps: 1_000,
    });
    assert_eq!(
        dup_and_unordered.verify_integrity(),
        Err(SimulationError::MissingAlgorithmCardMetadata(
            "mechanisms_canonical_order".into()
        ))
    );
}
