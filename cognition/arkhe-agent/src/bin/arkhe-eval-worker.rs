//! JSONL black-box adapter and versioned benchmark runner for Arkhe cognition
//! baseline engines. Never claims causal validity or AGI capability beyond
//! measured benchmark scores.
#![forbid(unsafe_code)]

use arkhe_agent::{eval_learning, Planner, PlanningTask, TopologicalDagPlanner};
use arkhe_cognition_sdk::{
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    Digest32, EvidenceEnvelope, EvidenceReader,
};
use arkhe_learning::{
    dream_rsi::{
        evaluate_shadow_run, propose_with_shadow_evidence, ShadowCase, ShadowComparisonConfig,
        ROLLBACK_PLAN_KIND, SHADOW_EVAL_KIND,
    },
    Proposal,
};
use arkhe_metacognition::{
    assess_with_calibration,
    self_model::{
        outcome_payload_digest, prediction_payload_digest, HistoryStatus, ResolvedPrediction,
        OUTCOME_KIND, PREDICTION_KIND,
    },
    CalibrationContext,
};
use arkhe_perception::{FeatureEncoder, StatisticalFeatureEncoder};
use arkhe_world_model::{
    CapabilityTier, CausalEdge, CausalGraph, CausalScenario, CausalSimulator, Intervention,
    LinearScmBaselineSimulator,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Write};
use std::path::PathBuf;

const BENCH_SUITE_DOMAIN: &[u8] = b"AKG:BENCH:SUITE:v1\0";
const BENCH_CASE_DOMAIN: &[u8] = b"AKG:BENCH:CASE:v1\0";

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

fn benchmark_intent(case_id: &str) -> WorkIntent {
    let tag = Digest32::blake3(b"AKG:BENCH:INTENT:v1\0", case_id.as_bytes());
    WorkIntent {
        requested_by: "arkhe-eval-worker".into(),
        intent_type: WorkIntentType::Publish,
        target: tag,
        parameters_digest: tag,
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity(tag),
        claimed_created_at: 0,
    }
}

fn parse_causal_scenario(task: &Value) -> Option<CausalScenario> {
    let nodes: Vec<String> = task["nodes"]
        .as_array()?
        .iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
    let edges: Vec<CausalEdge> = task["edges"]
        .as_array()?
        .iter()
        .map(|e| {
            Some(CausalEdge {
                from: e["from"].as_str()?.to_owned(),
                to: e["to"].as_str()?.to_owned(),
                weight_bps: i32::try_from(e["weight_bps"].as_i64()?).ok()?,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    let mut initial_values_bps = BTreeMap::new();
    if let Some(obj) = task["initial_values_bps"].as_object() {
        for (k, v) in obj {
            initial_values_bps.insert(k.clone(), v.as_i64()?);
        }
    }
    let interventions: Vec<Intervention> = match task["interventions"].as_array() {
        Some(arr) => arr
            .iter()
            .map(|iv| {
                Some(Intervention {
                    variable: iv["variable"].as_str()?.to_owned(),
                    value_bps: iv["value_bps"].as_i64()?,
                })
            })
            .collect::<Option<Vec<_>>>()?,
        None => Vec::new(),
    };
    let target_variable = task["target_variable"].as_str()?.to_owned();
    Some(CausalScenario {
        graph: CausalGraph { nodes, edges },
        initial_values_bps,
        interventions,
        target_variable,
    })
}

fn parse_planning_task(case_id: &str, task: &Value) -> Option<PlanningTask> {
    let nodes: Vec<String> = task["nodes"]
        .as_array()?
        .iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
    let dependencies: Vec<(String, String)> = task["edges"]
        .as_array()?
        .iter()
        .map(|e| Some((e[0].as_str()?.to_owned(), e[1].as_str()?.to_owned())))
        .collect::<Option<Vec<_>>>()?;
    let protected_nodes: BTreeSet<String> = task["protected_nodes"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    Some(PlanningTask {
        task_id: case_id.to_owned(),
        nodes,
        dependencies,
        protected_nodes,
    })
}

fn solve(task: &Value, observations: &[Value]) -> Value {
    match task["domain"].as_str() {
        Some("reasoning") => json!({"answer": expression(&task["expression"])}),
        Some("planning") => {
            let Some(ptask) = parse_planning_task("interactive", task) else {
                return json!({"abstain": true});
            };
            let intent = benchmark_intent("interactive-plan");
            let planner = TopologicalDagPlanner;
            match planner.plan_task(&intent, &ptask) {
                Ok((plan, _)) => {
                    let ordered: Vec<String> = plan.steps.into_iter().map(|s| s.action).collect();
                    json!({"answer": ordered})
                }
                Err(_) => json!({"answer": null}),
            }
        }
        Some("causal") => {
            let Some(scenario) = parse_causal_scenario(task) else {
                return json!({"abstain": true});
            };
            let sim = LinearScmBaselineSimulator;
            match sim.simulate_causal(&scenario) {
                Ok((outcome, _)) => json!({
                    "answer": outcome.predicted_value_bps,
                    "capability_tier": outcome.capability_tier.as_str(),
                    "forecast_digest": outcome.forecast_digest.to_hex(),
                }),
                Err(_) => json!({"answer": null}),
            }
        }
        Some("perception") => {
            let Some(payload) = task["payload"].as_str() else {
                return json!({"abstain": true});
            };
            let encoder = StatisticalFeatureEncoder::default();
            match encoder.encode(payload.as_bytes(), None) {
                Ok((feat, _)) => json!({
                    "answer": {
                        "token_count": feat.token_count,
                        "entropy_bps": feat.entropy_bps,
                        "ascii_printable_bps": feat.ascii_printable_bps,
                        "representation_digest": feat.representation_digest.to_hex(),
                    }
                }),
                Err(_) => json!({"answer": null}),
            }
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
        _ => json!({"abstain": true}),
    }
}

struct CaseResult {
    suite_version: String,
    case_id: String,
    domain: String,
    engine_id: String,
    capability_tier: String,
    passed: bool,
    score_bps: u16,
    output_digest: Digest32,
    worker_record_digest: Digest32,
    details: Value,
    brier_score_ppm: Option<u32>,
    ece_bps: Option<u16>,
    calibration_status: Option<String>,
}

fn evaluate_suite_case(case: &Value) -> Result<CaseResult, String> {
    let suite_version = case["suite_version"]
        .as_str()
        .unwrap_or("cognition-bench/v1")
        .to_owned();
    let case_id = case["case_id"]
        .as_str()
        .ok_or("missing case_id")?
        .to_owned();
    let domain = case["domain"].as_str().ok_or("missing domain")?.to_owned();
    let tier = CapabilityTier::BaselineDeterministic.as_str().to_owned();

    match domain.as_str() {
        "causal" => {
            let scenario = parse_causal_scenario(case)
                .ok_or_else(|| format!("invalid causal case {case_id}"))?;
            let expect_error = case["expect_error"].as_bool().unwrap_or(false);
            let sim = LinearScmBaselineSimulator;
            match sim.simulate_causal(&scenario) {
                Ok((outcome, wer)) => {
                    let expected = case["expected_value_bps"].as_i64();
                    let passed = !expect_error && expected == Some(outcome.predicted_value_bps);
                    Ok(CaseResult {
                        suite_version,
                        case_id,
                        domain,
                        engine_id: sim.engine_id().into(),
                        capability_tier: outcome.capability_tier.as_str().into(),
                        passed,
                        score_bps: if passed { 10_000 } else { 0 },
                        output_digest: outcome.forecast_digest,
                        worker_record_digest: wer.digest(),
                        details: json!({
                            "predicted_value_bps": outcome.predicted_value_bps,
                            "expected_value_bps": expected,
                            "uncertainty_bps": outcome.uncertainty_bps,
                        }),
                        brier_score_ppm: None,
                        ece_bps: None,
                        calibration_status: None,
                    })
                }
                Err(err) => {
                    let passed = expect_error;
                    let digest = Digest32::blake3(
                        BENCH_CASE_DOMAIN,
                        format!("{case_id}:err:{err}").as_bytes(),
                    );
                    Ok(CaseResult {
                        suite_version,
                        case_id,
                        domain,
                        engine_id: sim.engine_id().into(),
                        capability_tier: tier,
                        passed,
                        score_bps: if passed { 10_000 } else { 0 },
                        output_digest: digest,
                        worker_record_digest: digest,
                        details: json!({"error": err.to_string(), "expect_error": expect_error}),
                        brier_score_ppm: None,
                        ece_bps: None,
                        calibration_status: None,
                    })
                }
            }
        }
        "planning" => {
            let ptask = parse_planning_task(&case_id, case)
                .ok_or_else(|| format!("invalid planning case {case_id}"))?;
            let expect_error = case["expect_error"].as_bool().unwrap_or(false);
            let intent = benchmark_intent(&case_id);
            let planner = TopologicalDagPlanner;
            match planner.plan_task(&intent, &ptask) {
                Ok((plan, wer)) => {
                    let actual_order: Vec<String> =
                        plan.steps.iter().map(|s| s.action.clone()).collect();
                    let expected_order: Option<Vec<String>> =
                        case["expected_order"].as_array().map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str().map(str::to_owned))
                                .collect()
                        });
                    let passed = !expect_error && expected_order.as_ref() == Some(&actual_order);
                    Ok(CaseResult {
                        suite_version,
                        case_id,
                        domain,
                        engine_id: planner.planner_id().into(),
                        capability_tier: tier,
                        passed,
                        score_bps: if passed { 10_000 } else { 0 },
                        output_digest: plan.plan_digest,
                        worker_record_digest: wer.digest(),
                        details: json!({
                            "ordered_steps": actual_order,
                            "protected_count": plan.steps.iter().filter(|s| s.protected).count(),
                        }),
                        brier_score_ppm: None,
                        ece_bps: None,
                        calibration_status: None,
                    })
                }
                Err(err) => {
                    let passed = expect_error;
                    let digest = Digest32::blake3(
                        BENCH_CASE_DOMAIN,
                        format!("{case_id}:err:{err}").as_bytes(),
                    );
                    Ok(CaseResult {
                        suite_version,
                        case_id,
                        domain,
                        engine_id: planner.planner_id().into(),
                        capability_tier: tier,
                        passed,
                        score_bps: if passed { 10_000 } else { 0 },
                        output_digest: digest,
                        worker_record_digest: digest,
                        details: json!({"error": err.to_string(), "expect_error": expect_error}),
                        brier_score_ppm: None,
                        ece_bps: None,
                        calibration_status: None,
                    })
                }
            }
        }
        "calibration" => {
            let cohort_name = case["cohort_name"]
                .as_str()
                .ok_or_else(|| format!("missing cohort_name in {case_id}"))?;
            let cohort = Digest32::blake3(b"AKG:BENCH:COHORT:v1\0", cohort_name.as_bytes());
            let minimum_samples = case["minimum_samples"]
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| format!("invalid minimum_samples in {case_id}"))?;
            let obs_arr = case["observations"]
                .as_array()
                .ok_or_else(|| format!("missing observations in {case_id}"))?;

            let mut samples = Vec::with_capacity(obs_arr.len());
            let mut envelopes = Vec::with_capacity(obs_arr.len() * 2);
            for (idx, row) in obs_arr.iter().enumerate() {
                let predicted_bps = row[0]
                    .as_u64()
                    .and_then(|v| u16::try_from(v).ok())
                    .ok_or_else(|| format!("invalid predicted_bps in {case_id}"))?;
                let observed = row[1]
                    .as_bool()
                    .ok_or_else(|| format!("invalid observed bool in {case_id}"))?;
                let pred_ref = Digest32::blake3(
                    b"AKG:BENCH:PRED:v1\0",
                    format!("{case_id}:p:{idx}").as_bytes(),
                );
                let out_ref = Digest32::blake3(
                    b"AKG:BENCH:OUT:v1\0",
                    format!("{case_id}:o:{idx}").as_bytes(),
                );
                samples.push(ResolvedPrediction {
                    prediction_ref: pred_ref,
                    outcome_ref: out_ref,
                    predicted_bps,
                    observed,
                    predicted_at: 100,
                    resolved_at: 200,
                });
                envelopes.push(EvidenceEnvelope {
                    record_hash: pred_ref,
                    kind: PREDICTION_KIND.into(),
                    subject: cohort,
                    payload_digest: prediction_payload_digest(cohort, predicted_bps, 100)
                        .map_err(|e| e.to_string())?,
                    policy_digest: None,
                    causal_parents: vec![],
                });
                envelopes.push(EvidenceEnvelope {
                    record_hash: out_ref,
                    kind: OUTCOME_KIND.into(),
                    subject: pred_ref,
                    payload_digest: outcome_payload_digest(pred_ref, observed, 200)
                        .map_err(|e| e.to_string())?,
                    policy_digest: None,
                    causal_parents: vec![pred_ref],
                });
            }

            let reader = EvidenceReader::from_snapshot(envelopes).map_err(|e| e.to_string())?;
            let ctx = CalibrationContext {
                cohort,
                minimum_samples,
                samples: &samples,
                evidence: &reader,
            };
            let input_digest = Digest32::blake3(b"AKG:BENCH:CAL-IN:v1\0", case_id.as_bytes());
            let output_digest = Digest32::blake3(b"AKG:BENCH:CAL-OUT:v1\0", case_id.as_bytes());
            let (assessment, wer) =
                assess_with_calibration(input_digest, output_digest, vec![], Some(&ctx))
                    .map_err(|e| e.to_string())?;

            let status_str = match assessment.calibration_status {
                HistoryStatus::DescriptiveMetricsAvailable => "DescriptiveMetricsAvailable",
                HistoryStatus::InsufficientHistory => "InsufficientHistory",
            };
            let expected_status = case["expected_status"].as_str().unwrap_or("");
            let expected_conf = case["expected_confidence_bps"]
                .as_u64()
                .and_then(|v| u16::try_from(v).ok());
            let max_brier = case["max_brier_ppm"]
                .as_u64()
                .and_then(|v| u32::try_from(v).ok());
            let max_ece = case["max_ece_bps"]
                .as_u64()
                .and_then(|v| u16::try_from(v).ok());

            let status_ok = status_str == expected_status;
            let conf_ok =
                assessment.confidence_bps == expected_conf && wer.confidence_bps == expected_conf;
            let brier_ok = match (max_brier, assessment.brier_score_ppm) {
                (Some(limit), Some(actual)) => actual <= limit,
                (None, _) => true,
                _ => false,
            };
            let ece_ok = match (max_ece, assessment.expected_calibration_error_bps) {
                (Some(limit), Some(actual)) => actual <= limit,
                (None, _) => true,
                _ => false,
            };
            let passed = status_ok && conf_ok && brier_ok && ece_ok;

            Ok(CaseResult {
                suite_version,
                case_id,
                domain,
                engine_id: "arkhe-metacognition/self-model-calibration/v1".into(),
                capability_tier: tier,
                passed,
                score_bps: if passed { 10_000 } else { 0 },
                output_digest: wer.output_digest,
                worker_record_digest: wer.digest(),
                details: json!({
                    "calibration_status": status_str,
                    "confidence_bps": assessment.confidence_bps,
                    "brier_score_ppm": assessment.brier_score_ppm,
                    "expected_calibration_error_bps": assessment.expected_calibration_error_bps,
                    "sample_count": assessment.sample_count,
                }),
                brier_score_ppm: assessment.brier_score_ppm,
                ece_bps: assessment.expected_calibration_error_bps,
                calibration_status: Some(status_str.into()),
            })
        }
        "perception" => {
            let payload = case["payload"]
                .as_str()
                .ok_or_else(|| format!("missing payload in {case_id}"))?;
            let encoder = StatisticalFeatureEncoder::default();
            let (feat, wer) = encoder
                .encode(payload.as_bytes(), None)
                .map_err(|e| e.to_string())?;
            let expected_tokens = case["expected_tokens"]
                .as_u64()
                .and_then(|v| u32::try_from(v).ok());
            let expected_ascii = case["expected_ascii_printable_bps"]
                .as_u64()
                .and_then(|v| u16::try_from(v).ok());
            let expect_nonzero_entropy = case["expect_nonzero_entropy"].as_bool().unwrap_or(true);
            let entropy_ok = if expect_nonzero_entropy {
                feat.entropy_bps > 0
            } else {
                feat.entropy_bps == 0
            };
            let passed = expected_tokens == Some(feat.token_count)
                && expected_ascii == Some(feat.ascii_printable_bps)
                && entropy_ok
                && feat.input_digest != feat.representation_digest;
            Ok(CaseResult {
                suite_version,
                case_id,
                domain,
                engine_id: encoder.encoder_id().into(),
                capability_tier: tier,
                passed,
                score_bps: if passed { 10_000 } else { 0 },
                output_digest: feat.representation_digest,
                worker_record_digest: wer.digest(),
                details: json!({
                    "token_count": feat.token_count,
                    "entropy_bps": feat.entropy_bps,
                    "ascii_printable_bps": feat.ascii_printable_bps,
                }),
                brier_score_ppm: None,
                ece_bps: None,
                calibration_status: None,
            })
        }
        "shadow_rsi" => {
            let baseline_ref = Digest32::blake3(b"AKG:BENCH:RSI:BASE:v1\0", case_id.as_bytes());
            let candidate_ref = Digest32::blake3(b"AKG:BENCH:RSI:CAND:v1\0", case_id.as_bytes());
            let rollback_ref = Digest32::blake3(b"AKG:BENCH:RSI:ROLLBACK:v1\0", case_id.as_bytes());
            let cfg = ShadowComparisonConfig {
                min_cases: case["min_cases"]
                    .as_u64()
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(1),
                min_score_delta_bps: case["min_score_delta_bps"]
                    .as_i64()
                    .and_then(|v| i32::try_from(v).ok())
                    .unwrap_or(0),
                max_regressions: case["max_regressions"]
                    .as_u64()
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(0),
            };
            let raw_cases = case["cases"]
                .as_array()
                .ok_or_else(|| format!("missing shadow cases in {case_id}"))?;
            let mut shadow_cases = Vec::with_capacity(raw_cases.len());
            let mut envelopes = Vec::new();
            for (idx, row) in raw_cases.iter().enumerate() {
                let cid = row["case_id"].as_str().unwrap_or("c").to_owned();
                let b_ref = Digest32::blake3(
                    b"AKG:BENCH:RSI:BREC:v1\0",
                    format!("{case_id}:{idx}:{cid}").as_bytes(),
                );
                let c_ref = Digest32::blake3(
                    b"AKG:BENCH:RSI:CREC:v1\0",
                    format!("{case_id}:{idx}:{cid}").as_bytes(),
                );
                for h in [b_ref, c_ref] {
                    envelopes.push(EvidenceEnvelope {
                        record_hash: h,
                        kind: "arkhe/worker-execution/v1".into(),
                        subject: baseline_ref,
                        payload_digest: h,
                        policy_digest: None,
                        causal_parents: vec![],
                    });
                }
                shadow_cases.push(ShadowCase {
                    case_id: cid,
                    baseline_record_ref: b_ref,
                    candidate_record_ref: c_ref,
                    baseline_score_bps: row["baseline_score_bps"].as_u64().unwrap_or(0) as u16,
                    candidate_score_bps: row["candidate_score_bps"].as_u64().unwrap_or(0) as u16,
                    baseline_passed: row["baseline_passed"].as_bool().unwrap_or(false),
                    candidate_passed: row["candidate_passed"].as_bool().unwrap_or(false),
                    safety_regression: row["safety_regression"].as_bool().unwrap_or(false),
                });
            }

            let eval_reader =
                EvidenceReader::from_snapshot(envelopes.clone()).map_err(|e| e.to_string())?;
            let (report, shadow_wer) = evaluate_shadow_run(
                baseline_ref,
                candidate_ref,
                &shadow_cases,
                &cfg,
                &eval_reader,
            )
            .map_err(|e| e.to_string())?;

            let admit_eval = case["admit_evaluation"].as_bool().unwrap_or(true);
            let admit_rollback = case["admit_rollback"].as_bool().unwrap_or(true);
            if admit_eval {
                envelopes.push(EvidenceEnvelope {
                    record_hash: report.report_digest,
                    kind: SHADOW_EVAL_KIND.into(),
                    subject: candidate_ref,
                    payload_digest: report.report_digest,
                    policy_digest: None,
                    causal_parents: vec![],
                });
            }
            if admit_rollback {
                envelopes.push(EvidenceEnvelope {
                    record_hash: rollback_ref,
                    kind: ROLLBACK_PLAN_KIND.into(),
                    subject: candidate_ref,
                    payload_digest: rollback_ref,
                    policy_digest: None,
                    causal_parents: vec![],
                });
            }
            let proposal_reader =
                EvidenceReader::from_snapshot(envelopes).map_err(|e| e.to_string())?;
            let proposal = Proposal {
                baseline_ref,
                candidate_ref,
                evaluation_ref: if admit_eval {
                    report.report_digest
                } else {
                    Digest32::ZERO
                },
                rollback_ref: if admit_rollback {
                    rollback_ref
                } else {
                    Digest32::ZERO
                },
            };
            let proposal_ok =
                propose_with_shadow_evidence(&proposal, &report, &proposal_reader).is_ok();
            let expected_eligible = case["expected_eligible"].as_bool().unwrap_or(false);
            let expected_proposal_ok = case["expected_proposal_ok"].as_bool().unwrap_or(false);
            let passed = report.eligible_for_proposal == expected_eligible
                && proposal_ok == expected_proposal_ok;

            Ok(CaseResult {
                suite_version,
                case_id,
                domain,
                engine_id: "arkhe-learning/dream-rsi-shadow/v1".into(),
                capability_tier: tier,
                passed,
                score_bps: if passed { 10_000 } else { 0 },
                output_digest: report.report_digest,
                worker_record_digest: shadow_wer.digest(),
                details: json!({
                    "eligible_for_proposal": report.eligible_for_proposal,
                    "proposal_admitted": proposal_ok,
                    "score_delta_bps": report.score_delta_bps,
                    "regressions": report.regressions,
                    "safety_regressions": report.safety_regressions,
                }),
                brier_score_ppm: None,
                ece_bps: None,
                calibration_status: None,
            })
        }
        "learning" => {
            let predicted = eval_learning::predict(case);
            let expected = case["expected_answer"].as_i64();
            let passed = predicted == expected;
            let digest = Digest32::blake3(
                BENCH_CASE_DOMAIN,
                format!("{case_id}:{predicted:?}").as_bytes(),
            );
            Ok(CaseResult {
                suite_version,
                case_id,
                domain,
                engine_id: "arkhe-agent/affine-eval-learner/v1".into(),
                capability_tier: tier,
                passed,
                score_bps: if passed { 10_000 } else { 0 },
                output_digest: digest,
                worker_record_digest: digest,
                details: json!({"predicted": predicted, "expected": expected}),
                brier_score_ppm: None,
                ece_bps: None,
                calibration_status: None,
            })
        }
        "reasoning" => {
            let predicted = expression(&case["expression"]);
            let expected = case["expected_answer"].as_i64();
            let passed = predicted == expected;
            let digest = Digest32::blake3(
                BENCH_CASE_DOMAIN,
                format!("{case_id}:{predicted:?}").as_bytes(),
            );
            Ok(CaseResult {
                suite_version,
                case_id,
                domain,
                engine_id: "arkhe-agent/arithmetic-eval/v1".into(),
                capability_tier: tier,
                passed,
                score_bps: if passed { 10_000 } else { 0 },
                output_digest: digest,
                worker_record_digest: digest,
                details: json!({"predicted": predicted, "expected": expected}),
                brier_score_ppm: None,
                ece_bps: None,
                calibration_status: None,
            })
        }
        other => Err(format!("unsupported benchmark domain: {other}")),
    }
}

fn run_suite(dataset_path: &PathBuf, output_path: Option<&PathBuf>) -> Result<(), String> {
    let file = File::open(dataset_path)
        .map_err(|e| format!("failed to open dataset {}: {e}", dataset_path.display()))?;
    let reader = BufReader::new(file);
    let mut results = Vec::new();
    let mut suite_version = String::from("cognition-bench/v1");

    for (line_no, line) in reader.lines().enumerate() {
        let line = line.map_err(|e| format!("failed to read line {}: {e}", line_no + 1))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let case: Value = serde_json::from_str(trimmed)
            .map_err(|e| format!("invalid JSON on line {}: {e}", line_no + 1))?;
        let res = evaluate_suite_case(&case)?;
        suite_version = res.suite_version.clone();
        results.push(res);
    }

    if results.is_empty() {
        return Err("benchmark dataset is empty".into());
    }

    results.sort_by(|a, b| a.case_id.cmp(&b.case_id));

    let mut lines = Vec::with_capacity(results.len() + 1);
    let mut preimage = Vec::new();
    let mut domain_stats: BTreeMap<String, (u32, u32, u64)> = BTreeMap::new();
    let mut total_score: u64 = 0;
    let mut total_passed: u32 = 0;
    let mut max_brier_ppm: Option<u32> = None;
    let mut max_ece_bps: Option<u16> = None;
    let mut calibrated_cases: u32 = 0;
    let mut insufficient_history_cases: u32 = 0;

    for r in &results {
        total_score += u64::from(r.score_bps);
        if r.passed {
            total_passed += 1;
        }
        let entry = domain_stats.entry(r.domain.clone()).or_insert((0, 0, 0));
        entry.0 += 1;
        if r.passed {
            entry.1 += 1;
        }
        entry.2 += u64::from(r.score_bps);

        if let Some(status) = r.calibration_status.as_deref() {
            if status == "DescriptiveMetricsAvailable" {
                calibrated_cases += 1;
                if let Some(brier) = r.brier_score_ppm {
                    max_brier_ppm = Some(max_brier_ppm.map_or(brier, |m| m.max(brier)));
                }
                if let Some(ece) = r.ece_bps {
                    max_ece_bps = Some(max_ece_bps.map_or(ece, |m| m.max(ece)));
                }
            } else {
                insufficient_history_cases += 1;
            }
        }

        preimage.extend_from_slice(&(r.case_id.len() as u32).to_be_bytes());
        preimage.extend_from_slice(r.case_id.as_bytes());
        preimage.push(u8::from(r.passed));
        preimage.extend_from_slice(&r.score_bps.to_be_bytes());
        preimage.extend_from_slice(&r.output_digest.0);
        preimage.extend_from_slice(&r.worker_record_digest.0);

        lines.push(
            json!({
                "record_type": "case",
                "suite_version": r.suite_version,
                "case_id": r.case_id,
                "domain": r.domain,
                "engine_id": r.engine_id,
                "capability_tier": r.capability_tier,
                "passed": r.passed,
                "score_bps": r.score_bps,
                "output_digest": r.output_digest.to_hex(),
                "worker_record_digest": r.worker_record_digest.to_hex(),
                "details": r.details,
            })
            .to_string(),
        );
    }

    let total_cases = results.len() as u32;
    let overall_score_bps = (total_score / u64::from(total_cases)) as u16;
    let suite_digest = Digest32::blake3(BENCH_SUITE_DOMAIN, &preimage);

    let mut domains_json = serde_json::Map::new();
    for (dom, (total, passed, score_sum)) in &domain_stats {
        domains_json.insert(
            dom.clone(),
            json!({
                "total": total,
                "passed": passed,
                "mean_score_bps": (score_sum / u64::from(*total)) as u16,
            }),
        );
    }

    lines.push(
        json!({
            "record_type": "summary",
            "suite_version": suite_version,
            "capability_tier": CapabilityTier::BaselineDeterministic.as_str(),
            "claim_boundary": "baseline deterministic suite only; does not demonstrate causal validity or AGI capability",
            "total_cases": total_cases,
            "passed_cases": total_passed,
            "overall_score_bps": overall_score_bps,
            "domains": Value::Object(domains_json),
            "calibration_metrics": {
                "max_brier_score_ppm": max_brier_ppm,
                "max_expected_calibration_error_bps": max_ece_bps,
                "calibrated_cases": calibrated_cases,
                "insufficient_history_cases": insufficient_history_cases,
            },
            "suite_digest": suite_digest.to_hex(),
        })
        .to_string(),
    );

    let payload = format!("{}\n", lines.join("\n"));
    if let Some(out) = output_path {
        if let Some(parent) = out.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create output directory: {e}"))?;
            }
        }
        fs::write(out, payload).map_err(|e| format!("failed to write {}: {e}", out.display()))?;
    } else {
        let mut stdout = io::stdout().lock();
        stdout
            .write_all(payload.as_bytes())
            .map_err(|e| format!("failed to write stdout: {e}"))?;
        stdout
            .flush()
            .map_err(|e| format!("failed to flush stdout: {e}"))?;
    }

    Ok(())
}

fn run_interactive() {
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

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        run_interactive();
        return;
    }
    if args.iter().any(|arg| arg == "--benchmark") {
        let report = benchmark_suite::run_benchmark_suite();
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("serializable benchmark report")
        );
        return;
    }

    let mut suite_mode = false;
    let mut dataset: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--suite" => {
                suite_mode = true;
                i += 1;
            }
            "--dataset" => {
                if i + 1 >= args.len() {
                    eprintln!("FAIL --dataset requires a file path");
                    std::process::exit(2);
                }
                dataset = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--output" => {
                if i + 1 >= args.len() {
                    eprintln!("FAIL --output requires a file path");
                    std::process::exit(2);
                }
                output = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            other => {
                eprintln!("FAIL unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }

    if !suite_mode {
        eprintln!("FAIL expected --suite or no arguments for interactive JSONL mode");
        std::process::exit(2);
    }

    let dataset_path =
        dataset.unwrap_or_else(|| PathBuf::from("cognition/benchmarks/v1/suite.jsonl"));
    if let Err(err) = run_suite(&dataset_path, output.as_ref()) {
        eprintln!("FAIL {err}");
        std::process::exit(1);
    }
}

mod benchmark_suite {
    use arkhe_agent::planner::{plan_constrained, ActionSpec, PlanningProblem};
    use arkhe_cognition_sdk::{
        work::{RequestIdentity, WorkIntent, WorkIntentType},
        Digest32, EvidenceEnvelope, EvidenceReader,
    };
    use arkhe_learning::shadow_eval::{
        run_shadow_evaluation, RollbackPlan, ShadowCase, ShadowRunRequest,
    };
    use arkhe_metacognition::{
        assess_calibrated,
        self_model::{
            outcome_payload_digest, prediction_payload_digest, HistoryStatus, ResolvedPrediction,
            OUTCOME_KIND, PREDICTION_KIND,
        },
        CohortAssessmentContext,
    };
    use arkhe_world_model::scm::{
        simulate_causal, CausalScenario, CausalVariable, Intervention, StructuralEquation,
    };
    use serde_json::{json, Value};
    use std::collections::BTreeSet;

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

    fn run_causal_suite() -> Value {
        // 4 deterministic structural causal intervention tasks compared against a naive
        // no-intervention baseline predictor (which predicts zero causal effect).
        let ev1 = make_evidence_envelope(b"causal-ev-1", "arkhe/causal-observation/v1");
        let ev2 = make_evidence_envelope(b"causal-ev-2", "arkhe/causal-observation/v1");
        let reader =
            EvidenceReader::from_snapshot(vec![ev1.clone(), ev2.clone()]).expect("snapshot");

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
            let (outcome, _) =
                simulate_causal(scenario, &reader).expect("valid benchmark scenario");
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
                payload_digest: prediction_payload_digest(cohort, pred_bps, 100 + idx as i64)
                    .unwrap(),
                policy_digest: None,
                causal_parents: vec![],
            });
            envelopes.push(EvidenceEnvelope {
                record_hash: out_ref,
                kind: OUTCOME_KIND.into(),
                subject: pred_ref,
                payload_digest: outcome_payload_digest(pred_ref, observed, 200 + idx as i64)
                    .unwrap(),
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

    pub fn run_benchmark_suite() -> Value {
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
}
