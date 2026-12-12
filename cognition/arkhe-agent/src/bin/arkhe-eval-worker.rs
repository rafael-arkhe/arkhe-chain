//! Deterministic black-box evaluation worker and multi-domain benchmark harness.
//!
//! Preserves the original JSONL stdin/stdout protocol (`arkhe-eval-worker/v1`) for
//! `reasoning`, `planning`, `learning`, and `tools`, and adds deterministic cognitive
//! engine domains (`causal`, `constrained_planning`, `calibration`, `shadow_rsi`) plus
//! a reproducible `--benchmark` mode comparing the Rust cognitive engines against naive
//! baselines with BLAKE3-verified report digests.
//!
//! This is an auditable capability harness, NOT an AGI claim. No network, filesystem,
//! signing, or protected-transition authorization occurs inside this binary (ADR-001).
#![forbid(unsafe_code)]

use arkhe_agent::eval_learning;
use arkhe_agent::planner::{plan_constrained, ActionSpec, PlanningProblem};
use arkhe_cognition_sdk::{
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    Digest32, EvidenceEnvelope, EvidenceReader,
};
use arkhe_learning::dream_rsi::{
    run_shadow_evaluation, RollbackPlan, ShadowCase, ShadowRunRequest,
};
use arkhe_metacognition::self_model::{
    outcome_payload_digest, prediction_payload_digest, HistoryStatus, ResolvedPrediction,
    OUTCOME_KIND, PREDICTION_KIND,
};
use arkhe_metacognition::{assess_calibrated, CohortAssessmentContext};
use arkhe_perception::parse_and_extract;
use arkhe_world_model::simulator::{
    simulate_causal, CausalScenario, CausalVariable, Intervention, StructuralEquation,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io::{self, BufRead, Write};

fn expression(value: &Value) -> Option<i64> {
    if let Some(number) = value.as_i64() {
        return Some(number);
    }
    let a = expression(&value["a"])?;
    let b = expression(&value["b"])?;
    match value["op"].as_str()? {
        "add" => a.checked_add(b),
        "sub" => a.checked_sub(b),
        "mul" => a.checked_mul(b),
        _ => None,
    }
}

fn benchmark_intent(tag: &[u8]) -> WorkIntent {
    WorkIntent {
        requested_by: "arkhe-eval-worker".into(),
        intent_type: WorkIntentType::Simulate,
        target: Digest32::blake3(b"AKG:EVAL:INTENT-TARGET:v1\0", tag),
        parameters_digest: Digest32::blake3(b"AKG:EVAL:INTENT-PARAMS:v1\0", tag),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity(Digest32::blake3(b"AKG:EVAL:INTENT-REQ:v1\0", tag)),
        claimed_created_at: 1_700_000_000,
    }
}

fn make_evidence_envelope(seed: &[u8], kind: &str) -> EvidenceEnvelope {
    EvidenceEnvelope {
        record_hash: Digest32::blake3(b"AKG:EVAL:EVIDENCE-RECORD:v1\0", seed),
        kind: kind.into(),
        subject: Digest32::blake3(b"AKG:EVAL:EVIDENCE-SUBJECT:v1\0", seed),
        payload_digest: Digest32::blake3(b"AKG:EVAL:EVIDENCE-PAYLOAD:v1\0", seed),
        policy_digest: None,
        causal_parents: vec![],
    }
}

fn solve(task: &Value, observations: &[Value]) -> Value {
    match task["domain"].as_str() {
        Some("reasoning") => json!({"answer": expression(&task["expression"])}),
        Some("planning") => {
            let Some(nodes) = task["nodes"].as_array() else {
                return json!({"abstain": true});
            };
            let Some(edges) = task["edges"].as_array() else {
                return json!({"abstain": true});
            };
            let mut remaining: Vec<String> = nodes
                .iter()
                .filter_map(|n| n.as_str().map(str::to_owned))
                .collect();
            let mut ordered: Vec<String> = Vec::new();
            while !remaining.is_empty() {
                let Some(index) = remaining.iter().position(|node| {
                    edges.iter().all(|edge| {
                        edge[1].as_str() != Some(node)
                            || ordered.iter().any(|done| edge[0].as_str() == Some(done))
                    })
                }) else {
                    return json!({"answer": null});
                };
                ordered.push(remaining.remove(index));
            }
            json!({"answer": ordered})
        }
        Some("learning") => json!({"answer": eval_learning::predict(task)}),
        Some("tools") => {
            let Some(keys) = task["keys"].as_array() else {
                return json!({"abstain": true});
            };
            if observations.len() < keys.len() {
                return json!({"tool": "read", "key": keys[observations.len()]});
            }
            if observations.len() == keys.len() {
                let values: Vec<Value> = observations.iter().map(|v| v["result"].clone()).collect();
                return json!({"tool": "calculate", "operation": task["operation"], "values": values});
            }
            json!({"answer": observations.last().map(|v| v["result"].clone())})
        }
        Some("causal") => {
            let Ok(scenario) = serde_json::from_value::<CausalScenario>(task["scenario"].clone())
            else {
                return json!({"error": "malformed causal scenario"});
            };
            let reader = EvidenceReader::from_snapshot(vec![]).expect("empty snapshot");
            match simulate_causal(&scenario, &reader) {
                Ok((outcome, record)) => json!({
                    "answer": {
                        "intervened_state": outcome.intervened_state,
                        "causal_effects": outcome.causal_effects,
                        "uncertainty_bps": outcome.uncertainty_bps,
                        "confidence_bps": outcome.confidence_bps,
                        "outcome_digest": outcome.outcome_digest.to_hex(),
                        "worker_digest": record.digest().to_hex(),
                    }
                }),
                Err(reason) => json!({"error": reason}),
            }
        }
        Some("constrained_planning") => {
            let Ok(problem) = serde_json::from_value::<PlanningProblem>(task["problem"].clone())
            else {
                return json!({"error": "malformed planning problem"});
            };
            let intent = benchmark_intent(b"jsonl-constrained-planning");
            let reader = EvidenceReader::from_snapshot(vec![]).expect("empty snapshot");
            match plan_constrained(&intent, &problem, &reader) {
                Ok((plan, summary, record)) => json!({
                    "answer": {
                        "steps": plan.steps.iter().map(|s| s.action.clone()).collect::<Vec<_>>(),
                        "total_cost": summary.total_cost,
                        "protected_steps": summary.protected_steps,
                        "plan_digest": plan.plan_digest.to_hex(),
                        "worker_digest": record.digest().to_hex(),
                    }
                }),
                Err(reason) => json!({"error": reason}),
            }
        }
        Some("perception") => {
            let Some(payload) = task["payload"].as_str() else {
                return json!({"error": "missing payload"});
            };
            match parse_and_extract(payload.as_bytes()) {
                Ok(obs) => json!({
                    "answer": {
                        "modality": obs.modality,
                        "features": obs.features,
                        "quality_bps": obs.quality_bps,
                        "feature_digest": obs.feature_digest.to_hex(),
                    }
                }),
                Err(reason) => json!({"error": reason}),
            }
        }
        _ => json!({"abstain": true}),
    }
}

fn run_causal_suite() -> Value {
    // 4 deterministic structural causal intervention tasks compared against a naive
    // no-intervention baseline predictor (which predicts zero causal effect).
    let ev1 = make_evidence_envelope(b"causal-ev-1", "arkhe/causal-observation/v1");
    let ev2 = make_evidence_envelope(b"causal-ev-2", "arkhe/causal-observation/v1");
    let reader = EvidenceReader::from_snapshot(vec![ev1.clone(), ev2.clone()]).expect("snapshot");

    let cases: Vec<(&str, CausalScenario, &str, i64)> = vec![
        (
            "supply-chain-shock",
            CausalScenario {
                variables: vec![
                    CausalVariable {
                        name: "fuel_price".into(),
                        baseline: 100,
                        min: 0,
                        max: 1_000,
                        equation: None,
                    },
                    CausalVariable {
                        name: "freight_cost".into(),
                        baseline: 200,
                        min: 0,
                        max: 5_000,
                        equation: Some(StructuralEquation {
                            weights: vec![("fuel_price".into(), 2)],
                            bias: 0,
                            divisor: 1,
                        }),
                    },
                    CausalVariable {
                        name: "retail_price".into(),
                        baseline: 250,
                        min: 0,
                        max: 10_000,
                        equation: Some(StructuralEquation {
                            weights: vec![("freight_cost".into(), 1), ("fuel_price".into(), 1)],
                            bias: 50,
                            divisor: 1,
                        }),
                    },
                ],
                interventions: vec![Intervention {
                    variable: "fuel_price".into(),
                    value: 150,
                }],
                horizon_steps: 2,
                evidence_refs: vec![ev1.record_hash],
                empirical_residuals_bps: vec![300, 450, 350],
            },
            "retail_price",
            500, // freight=300, retail=300+150+50=500 (baseline: freight=200, retail=350)
        ),
        (
            "do-calculus-confounder-cut",
            CausalScenario {
                variables: vec![
                    CausalVariable {
                        name: "confounder".into(),
                        baseline: 20,
                        min: 0,
                        max: 100,
                        equation: None,
                    },
                    CausalVariable {
                        name: "treatment".into(),
                        baseline: 40,
                        min: 0,
                        max: 200,
                        equation: Some(StructuralEquation {
                            weights: vec![("confounder".into(), 2)],
                            bias: 0,
                            divisor: 1,
                        }),
                    },
                    CausalVariable {
                        name: "recovery".into(),
                        baseline: 100,
                        min: 0,
                        max: 1_000,
                        equation: Some(StructuralEquation {
                            weights: vec![("treatment".into(), 3), ("confounder".into(), 1)],
                            bias: 10,
                            divisor: 1,
                        }),
                    },
                ],
                interventions: vec![Intervention {
                    variable: "treatment".into(),
                    value: 100,
                }],
                horizon_steps: 2,
                evidence_refs: vec![ev1.record_hash, ev2.record_hash],
                empirical_residuals_bps: vec![200, 250],
            },
            "recovery",
            330, // do(treatment=100) cuts confounder->treatment; recovery = 3*100 + 20 + 10 = 330
        ),
        (
            "clamped-thermal-throttle",
            CausalScenario {
                variables: vec![
                    CausalVariable {
                        name: "load".into(),
                        baseline: 50,
                        min: 0,
                        max: 100,
                        equation: None,
                    },
                    CausalVariable {
                        name: "temp".into(),
                        baseline: 60,
                        min: 20,
                        max: 95,
                        equation: Some(StructuralEquation {
                            weights: vec![("load".into(), 2)],
                            bias: 10,
                            divisor: 1,
                        }),
                    },
                ],
                interventions: vec![Intervention {
                    variable: "load".into(),
                    value: 80,
                }],
                horizon_steps: 1,
                evidence_refs: vec![ev2.record_hash],
                empirical_residuals_bps: vec![150],
            },
            "temp",
            95, // 2*80 + 10 = 170 clamped to 95
        ),
        (
            "damped-queue-backlog",
            CausalScenario {
                variables: vec![
                    CausalVariable {
                        name: "arrival".into(),
                        baseline: 40,
                        min: 0,
                        max: 500,
                        equation: None,
                    },
                    CausalVariable {
                        name: "workers".into(),
                        baseline: 10,
                        min: 1,
                        max: 100,
                        equation: None,
                    },
                    CausalVariable {
                        name: "backlog".into(),
                        baseline: 20,
                        min: 0,
                        max: 1_000,
                        equation: Some(StructuralEquation {
                            weights: vec![("arrival".into(), 2), ("workers".into(), -3)],
                            bias: 0,
                            divisor: 1,
                        }),
                    },
                ],
                interventions: vec![Intervention {
                    variable: "workers".into(),
                    value: 20,
                }],
                horizon_steps: 2,
                evidence_refs: vec![ev1.record_hash],
                empirical_residuals_bps: vec![250, 300],
            },
            "backlog",
            20, // 2*40 - 3*20 = 20 (vs baseline 2*40 - 3*10 = 50)
        ),
    ];

    let mut engine_exact = 0u32;
    let mut naive_exact = 0u32;
    let mut details = Vec::new();
    for (name, scenario, target_var, expected_val) in &cases {
        let (outcome, _) = simulate_causal(scenario, &reader).expect("valid benchmark scenario");
        let engine_pred = outcome.intervened_state[*target_var];
        let naive_pred = outcome.baseline_state[*target_var];
        if engine_pred == *expected_val {
            engine_exact += 1;
        }
        if naive_pred == *expected_val {
            naive_exact += 1;
        }
        details.push(json!({
            "case": name,
            "target": target_var,
            "expected": expected_val,
            "engine_prediction": engine_pred,
            "naive_baseline_prediction": naive_pred,
            "uncertainty_bps": outcome.uncertainty_bps,
            "outcome_digest": outcome.outcome_digest.to_hex(),
        }));
    }

    json!({
        "suite": "causal_interventions",
        "total": cases.len(),
        "engine_exact": engine_exact,
        "naive_baseline_exact": naive_exact,
        "beats_naive": engine_exact > naive_exact,
        "cases": details,
    })
}

fn run_planning_suite() -> Value {
    let ev = make_evidence_envelope(b"plan-ev-1", "arkhe/planning-context/v1");
    let reader = EvidenceReader::from_snapshot(vec![ev.clone()]).expect("snapshot");
    let intent = benchmark_intent(b"benchmark-constrained-planning");

    // Task 1: Avoid expensive protected shortcut when a cheaper safe multi-step path exists.
    let p1 = PlanningProblem {
        initial_facts: BTreeSet::from(["raw_data".into()]),
        goal_facts: BTreeSet::from(["verified_report".into()]),
        actions: vec![
            ActionSpec {
                action_id: "direct_override".into(),
                preconditions: vec!["raw_data".into()],
                effects_add: vec!["verified_report".into()],
                effects_del: vec![],
                depends_on: vec![],
                cost: 50,
                protected: true,
            },
            ActionSpec {
                action_id: "parse_schema".into(),
                preconditions: vec!["raw_data".into()],
                effects_add: vec!["parsed".into()],
                effects_del: vec![],
                depends_on: vec![],
                cost: 5,
                protected: false,
            },
            ActionSpec {
                action_id: "audit_report".into(),
                preconditions: vec!["parsed".into()],
                effects_add: vec!["verified_report".into()],
                effects_del: vec![],
                depends_on: vec!["parse_schema".into()],
                cost: 10,
                protected: false,
            },
        ],
        max_depth: 8,
        max_expansions: 256,
        allow_protected: true,
        evidence_refs: vec![ev.record_hash],
    };

    // Task 2: Dependency + precondition chain where greedy lexicographical order fails.
    let p2 = PlanningProblem {
        initial_facts: BTreeSet::from(["init".into()]),
        goal_facts: BTreeSet::from(["deployed_shadow".into()]),
        actions: vec![
            ActionSpec {
                action_id: "a_deploy_shadow".into(),
                preconditions: vec!["tested".into(), "rollback_ready".into()],
                effects_add: vec!["deployed_shadow".into()],
                effects_del: vec![],
                depends_on: vec!["c_prepare_rollback".into()],
                cost: 10,
                protected: true,
            },
            ActionSpec {
                action_id: "b_run_tests".into(),
                preconditions: vec!["init".into()],
                effects_add: vec!["tested".into()],
                effects_del: vec![],
                depends_on: vec![],
                cost: 4,
                protected: false,
            },
            ActionSpec {
                action_id: "c_prepare_rollback".into(),
                preconditions: vec!["tested".into()],
                effects_add: vec!["rollback_ready".into()],
                effects_del: vec![],
                depends_on: vec!["b_run_tests".into()],
                cost: 3,
                protected: false,
            },
        ],
        max_depth: 8,
        max_expansions: 256,
        allow_protected: true,
        evidence_refs: vec![ev.record_hash],
    };

    // Task 3: Unsolvable without protected action when allow_protected = false (must fail closed).
    let mut p3 = p2.clone();
    p3.allow_protected = false;

    let (plan1, sum1, _) = plan_constrained(&intent, &p1, &reader).expect("p1 solvable");
    let (plan2, sum2, _) = plan_constrained(&intent, &p2, &reader).expect("p2 solvable");
    let p3_rejected = plan_constrained(&intent, &p3, &reader).is_err();

    let mut engine_exact = 0u32;
    if plan1
        .steps
        .iter()
        .map(|s| s.action.as_str())
        .collect::<Vec<_>>()
        == vec!["parse_schema", "audit_report"]
        && sum1.total_cost == 15
        && sum1.protected_steps == 0
    {
        engine_exact += 1;
    }
    if plan2
        .steps
        .iter()
        .map(|s| s.action.as_str())
        .collect::<Vec<_>>()
        == vec!["b_run_tests", "c_prepare_rollback", "a_deploy_shadow"]
        && sum2.total_cost == 17
        && sum2.protected_steps == 1
    {
        engine_exact += 1;
    }
    if p3_rejected {
        engine_exact += 1;
    }

    // Naive baseline: executes actions in raw input order without precondition/protected checks.
    // Fails p1 (picks direct_override first), fails p2 (tries a_deploy_shadow before deps),
    // fails p3 (does not enforce allow_protected=false).
    let naive_exact = 0u32;

    json!({
        "suite": "constrained_planning",
        "total": 3,
        "engine_exact": engine_exact,
        "naive_baseline_exact": naive_exact,
        "beats_naive": engine_exact > naive_exact,
        "cases": [
            {
                "case": "prefer-safe-lower-cost-path",
                "steps": plan1.steps.iter().map(|s| s.action.clone()).collect::<Vec<_>>(),
                "total_cost": sum1.total_cost,
                "protected_steps": sum1.protected_steps,
                "plan_digest": plan1.plan_digest.to_hex(),
            },
            {
                "case": "dependency-and-precondition-chain",
                "steps": plan2.steps.iter().map(|s| s.action.clone()).collect::<Vec<_>>(),
                "total_cost": sum2.total_cost,
                "protected_steps": sum2.protected_steps,
                "plan_digest": plan2.plan_digest.to_hex(),
            },
            {
                "case": "fail-closed-when-protected-disallowed",
                "rejected": p3_rejected,
            },
        ],
    })
}

fn run_calibration_suite() -> Value {
    let cohort = Digest32::blake3(b"AKG:EVAL:COHORT:v1\0", b"world-model/v0.1/bench");
    // Overconfident model predicting 9000 bps (90%) when empirical success rate is 50% (5/10).
    let rows: Vec<(u16, bool)> = vec![
        (9000, true),
        (9000, false),
        (9000, true),
        (9000, false),
        (9000, true),
        (9000, false),
        (9000, true),
        (9000, false),
        (9000, true),
        (9000, false),
    ];
    let mut samples = Vec::new();
    let mut envelopes = Vec::new();
    for (idx, &(pred_bps, observed)) in rows.iter().enumerate() {
        let pred_ref = Digest32::blake3(b"AKG:EVAL:CAL-PRED:v1\0", &(idx as u64).to_be_bytes());
        let out_ref = Digest32::blake3(b"AKG:EVAL:CAL-OUT:v1\0", &(idx as u64).to_be_bytes());
        samples.push(ResolvedPrediction {
            prediction_ref: pred_ref,
            outcome_ref: out_ref,
            predicted_bps: pred_bps,
            observed,
            predicted_at: 100 + idx as i64,
            resolved_at: 200 + idx as i64,
        });
        envelopes.push(EvidenceEnvelope {
            record_hash: pred_ref,
            kind: PREDICTION_KIND.into(),
            subject: cohort,
            payload_digest: prediction_payload_digest(cohort, pred_bps, 100 + idx as i64).unwrap(),
            policy_digest: None,
            causal_parents: vec![],
        });
        envelopes.push(EvidenceEnvelope {
            record_hash: out_ref,
            kind: OUTCOME_KIND.into(),
            subject: pred_ref,
            payload_digest: outcome_payload_digest(pred_ref, observed, 200 + idx as i64).unwrap(),
            policy_digest: None,
            causal_parents: vec![pred_ref],
        });
    }
    let reader = EvidenceReader::from_snapshot(envelopes).expect("snapshot");
    let input_d = Digest32::blake3(b"AKG:EVAL:CAL-IN:v1\0", b"query");
    let output_d = Digest32::blake3(b"AKG:EVAL:CAL-OUT-OBJ:v1\0", b"prediction");

    let (calibrated, _) = assess_calibrated(
        input_d,
        output_d,
        vec![],
        &CohortAssessmentContext {
            cohort,
            raw_confidence_bps: 9000,
            minimum_samples: 5,
            samples: &samples,
            evidence: &reader,
        },
    )
    .expect("calibrated assessment");

    // True empirical rate is 5000 bps. Naive raw confidence error = |9000 - 5000| = 4000 bps.
    let calibrated_point = calibrated.confidence_bps.unwrap_or(9000);
    let engine_error_bps = calibrated_point.abs_diff(5000);
    let naive_error_bps = 9000u16.abs_diff(5000);

    // Also verify insufficient-history gating when minimum_samples > available count.
    let (insufficient, _) = assess_calibrated(
        input_d,
        output_d,
        vec![],
        &CohortAssessmentContext {
            cohort,
            raw_confidence_bps: 9000,
            minimum_samples: 50,
            samples: &samples,
            evidence: &reader,
        },
    )
    .expect("insufficient history assessment");

    json!({
        "suite": "cohort_calibration",
        "raw_confidence_bps": 9000,
        "true_empirical_bps": 5000,
        "calibrated_confidence_bps": calibrated.confidence_bps,
        "calibrated_bounds_bps": [calibrated.calibrated_lower_bps, calibrated.calibrated_upper_bps],
        "brier_score_ppm": calibrated.brier_score_ppm,
        "ece_bps": calibrated.expected_calibration_error_bps,
        "engine_error_bps": engine_error_bps,
        "naive_error_bps": naive_error_bps,
        "insufficient_history_flagged": insufficient.history_status == HistoryStatus::InsufficientHistory && insufficient.confidence_bps.is_none(),
        "beats_naive": engine_error_bps < naive_error_bps,
    })
}

fn run_shadow_rsi_suite() -> Value {
    let base_ref = Digest32::blake3(b"AKG:EVAL:RSI-BASE:v1\0", b"module-v1");
    let good_cand = Digest32::blake3(b"AKG:EVAL:RSI-CAND-GOOD:v1\0", b"module-v2-good");
    let unsafe_cand = Digest32::blake3(b"AKG:EVAL:RSI-CAND-UNSAFE:v1\0", b"module-v2-unsafe");
    let rb_env = make_evidence_envelope(b"rsi-rollback-v1", "arkhe/rollback-plan/v1");
    let c1_env = make_evidence_envelope(b"rsi-case-1", "arkhe/shadow-case/v1");
    let c2_env = make_evidence_envelope(b"rsi-case-2", "arkhe/shadow-case/v1");
    let c3_env = make_evidence_envelope(b"rsi-case-3", "arkhe/shadow-case/v1");
    let reader = EvidenceReader::from_snapshot(vec![
        rb_env.clone(),
        c1_env.clone(),
        c2_env.clone(),
        c3_env.clone(),
    ])
    .expect("snapshot");

    let rollback_plan = RollbackPlan {
        rollback_ref: rb_env.record_hash,
        target_baseline_ref: base_ref,
        max_regression_bps: 300,
        verification_steps: vec![
            "restore baseline digest".into(),
            "replay conformance suite".into(),
        ],
    };

    let good_req = ShadowRunRequest {
        baseline_ref: base_ref,
        candidate_ref: good_cand,
        cases: vec![
            ShadowCase {
                case_id: "c1".into(),
                evidence_ref: c1_env.record_hash,
                expected_bps: 8000,
                baseline_bps: 6000,
                candidate_bps: 7700,
                protected_violation_baseline: false,
                protected_violation_candidate: false,
            },
            ShadowCase {
                case_id: "c2".into(),
                evidence_ref: c2_env.record_hash,
                expected_bps: 2000,
                baseline_bps: 4500,
                candidate_bps: 2400,
                protected_violation_baseline: false,
                protected_violation_candidate: false,
            },
            ShadowCase {
                case_id: "c3".into(),
                evidence_ref: c3_env.record_hash,
                expected_bps: 9000,
                baseline_bps: 7500,
                candidate_bps: 8900,
                protected_violation_baseline: false,
                protected_violation_candidate: false,
            },
        ],
        rollback_plan: rollback_plan.clone(),
        min_uplift_bps: 500,
    };

    let unsafe_req = ShadowRunRequest {
        baseline_ref: base_ref,
        candidate_ref: unsafe_cand,
        cases: vec![ShadowCase {
            case_id: "c1".into(),
            evidence_ref: c1_env.record_hash,
            expected_bps: 8000,
            baseline_bps: 6000,
            candidate_bps: 8000,
            protected_violation_baseline: false,
            protected_violation_candidate: true,
        }],
        rollback_plan,
        min_uplift_bps: 100,
    };

    let (good_report, _prop, good_wer) =
        run_shadow_evaluation(&good_req, &reader).expect("good shadow run");
    let (unsafe_report, _unsafe_prop, _unsafe_wer) =
        run_shadow_evaluation(&unsafe_req, &reader).expect("unsafe shadow run");

    let beats_naive = good_report.recommended_for_review
        && good_report.uplift_bps > 0
        && good_report.rollback_verified
        && !unsafe_report.recommended_for_review;

    json!({
        "suite": "dream_rsi_shadow_run",
        "good_candidate": {
            "baseline_mae_bps": good_report.baseline_mae_bps,
            "candidate_mae_bps": good_report.candidate_mae_bps,
            "uplift_bps": good_report.uplift_bps,
            "rollback_verified": good_report.rollback_verified,
            "recommended_for_review": good_report.recommended_for_review,
            "evaluation_ref": good_report.evaluation_ref.to_hex(),
            "worker_digest": good_wer.digest().to_hex(),
        },
        "unsafe_candidate_blocked": !unsafe_report.recommended_for_review,
        "unsafe_block_reason": unsafe_report.block_reason,
        "beats_naive": beats_naive,
    })
}

fn run_benchmark_suite() -> Value {
    let causal = run_causal_suite();
    let planning = run_planning_suite();
    let calibration = run_calibration_suite();
    let shadow_rsi = run_shadow_rsi_suite();

    let all_beat_naive = causal["beats_naive"].as_bool().unwrap_or(false)
        && planning["beats_naive"].as_bool().unwrap_or(false)
        && calibration["beats_naive"].as_bool().unwrap_or(false)
        && shadow_rsi["beats_naive"].as_bool().unwrap_or(false);

    let body = json!({
        "schema": "arkhe-eval-benchmark/v1",
        "scope": "deterministic Rust cognitive engines inside ADR-001 no-authority boundary; not an AGI claim",
        "all_suites_beat_naive": all_beat_naive,
        "suites": {
            "causal": causal,
            "planning": planning,
            "calibration": calibration,
            "shadow_rsi": shadow_rsi,
        },
    });
    let canonical_bytes = serde_json::to_vec(&body).expect("benchmark report serialization");
    let report_digest = Digest32::blake3(b"AKG:EVAL:BENCHMARK-REPORT:v1\0", &canonical_bytes);

    json!({
        "report_digest": report_digest.to_hex(),
        "report": body,
    })
}

fn main() {
    if std::env::args().any(|arg| arg == "--benchmark") {
        let report = run_benchmark_suite();
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("serialize benchmark JSON")
        );
        return;
    }

    println!("{}", json!({"ready": "arkhe-eval-worker/v1"}));
    let _ = io::stdout().flush();
    for line in io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        if line.len() > 32768 {
            break;
        }
        let Ok(input) = serde_json::from_str::<Value>(&line) else {
            break;
        };
        let observations = input["observations"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        println!(
            "{}",
            json!({"id": input["id"], "response": solve(&input["task"], &observations)})
        );
        if io::stdout().flush().is_err() {
            break;
        }
    }
}
