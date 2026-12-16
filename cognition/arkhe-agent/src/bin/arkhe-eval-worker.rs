//! JSONL black-box adapter, deterministic Rust candidate verifiers, and
//! versioned benchmark runner for Arkhe cognition baseline engines. Never claims
//! causal validity or AGI capability beyond measured benchmark scores.
//! External model capabilities are reported separately from Arkhe Rust verifier guarantees.
#![forbid(unsafe_code)]

use arkhe_agent::verified_plan::{plan_schema_digest, plan_verified, PLAN_CANDIDATE_KIND};
use arkhe_agent::{
    eval_learning, execute_attention_process_step, Planner, PlanningTask, TopologicalDagPlanner,
};
use arkhe_cognition_sdk::{
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    Digest32, EvidenceEnvelope, EvidenceReader, HostAdmission, UntrustedModelCandidate,
};
use arkhe_learning::{
    dream_rsi::{
        evaluate_shadow_run, propose_with_shadow_evidence, HostShadowCaseAttestationPayload,
        ShadowCase, ShadowComparisonConfig, SignedShadowReportAttestation,
        HOST_EVAL_ATTESTATION_KIND, HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN, ROLLBACK_PLAN_KIND,
        SHADOW_EVAL_KIND, SHADOW_REPORT_PAYLOAD_DOMAIN,
    },
    Proposal,
};
use arkhe_metacognition::{
    assess_with_calibration, pearson_correlation,
    self_model::{
        outcome_payload_digest, prediction_payload_digest, HistoryStatus, ResolvedPrediction,
        OUTCOME_KIND, PREDICTION_KIND,
    },
    AstDissociationConfig, AstDissociationReport, AttentionSchemaSelfModel,
    BaselineCalibrationConfig, CalibrationContext, CompetingSignal, FalsificationCriteria,
    MetacognitiveGate, NoiseThresholdBaselineReport, NoiseThresholdCalibrator,
    SeedDissociationMetrics, MIN_BASELINE_SEEDS,
};
use arkhe_perception::{FeatureEncoder, StatisticalFeatureEncoder};
use arkhe_world_model::{
    CapabilityTier, CausalEdge, CausalGraph, CausalScenario, CausalSimulator, Intervention,
    LinearScmBaselineSimulator,
};
use llguidance::api::TopLevelGrammar;
use llguidance::toktrie::ApproximateTokEnv;
use llguidance::{Matcher, ParserFactory};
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

fn affine_candidate_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "answer": { "type": "integer" },
            "confidence_bps": { "type": "integer", "minimum": 0, "maximum": 10000 }
        },
        "required": ["answer", "confidence_bps"]
    })
}

fn validate_with_llguidance(schema: &Value, raw_json: &[u8]) -> Result<(), &'static str> {
    if raw_json.is_empty() {
        return Err("empty candidate payload");
    }
    let env = ApproximateTokEnv::single_byte_env();
    let grammar = TopLevelGrammar::from_json_schema(schema.clone());
    let factory = ParserFactory::new_simple(&env).map_err(|_| "llguidance factory error")?;
    let parser = factory
        .create_parser(grammar)
        .map_err(|_| "invalid llguidance schema")?;
    let mut matcher = Matcher::new(Ok(parser));
    let tokens = env.tokenize_bytes(raw_json);
    matcher
        .consume_tokens(&tokens)
        .map_err(|_| "llguidance grammar violation")?;
    if !matcher.is_accepting().unwrap_or(false) {
        return Err("incomplete grammar-constrained payload");
    }
    Ok(())
}

fn verify_affine_candidate(task: &Value) -> Value {
    let raw_candidate = match task["candidate_json"].as_str() {
        Some(s) => s,
        None => {
            return json!({
                "verified": false,
                "format_valid": false,
                "error": "missing candidate_json",
                "verifier_scope": "rust-deterministic-verifier"
            })
        }
    };
    let schema = affine_candidate_schema();
    let schema_bytes = serde_json::to_vec(&schema).unwrap_or_default();
    let schema_digest = Digest32::blake3(b"AKG:EVAL:AFFINE:SCHEMA:v1\0", &schema_bytes);

    let format_check = validate_with_llguidance(&schema, raw_candidate.as_bytes());
    if let Err(err) = format_check {
        let artifact = Digest32::blake3(b"AKG:EVAL:ARTIFACT:REJECT:v1\0", raw_candidate.as_bytes());
        return json!({
            "verified": false,
            "format_valid": false,
            "error": err,
            "artifact_digest": artifact.to_hex(),
            "verifier_scope": "rust-deterministic-verifier"
        });
    }

    let model_id = task["model_id"].as_str().unwrap_or("external-model");
    let model_revision = task["model_revision"].as_str().unwrap_or("pinned");
    let mut host = HostAdmission::default();
    let candidate = UntrustedModelCandidate {
        model_id: model_id.into(),
        model_revision: model_revision.into(),
        kind: "arkhe/model-affine-candidate/v1".into(),
        grammar_schema_digest: schema_digest,
        payload_bytes: raw_candidate.as_bytes().to_vec(),
        causal_parents: vec![],
        policy_digest: None,
    };
    let (record_hash, reader) = match host.admit_model_candidate(&candidate, b"", b"") {
        Ok(res) => res,
        Err(err) => {
            return json!({
                "verified": false,
                "format_valid": true,
                "error": err,
                "verifier_scope": "rust-deterministic-verifier"
            })
        }
    };
    if reader
        .verify_payload(
            record_hash,
            arkhe_cognition_sdk::MODEL_CANDIDATE_PAYLOAD_DOMAIN,
            raw_candidate.as_bytes(),
        )
        .is_err()
    {
        return json!({
            "verified": false,
            "format_valid": true,
            "error": "host admission payload verification failed",
            "verifier_scope": "rust-deterministic-verifier"
        });
    }

    let parsed: Value = match serde_json::from_str(raw_candidate) {
        Ok(v) => v,
        Err(_) => {
            return json!({
                "verified": false,
                "format_valid": false,
                "error": "json parse error",
                "verifier_scope": "rust-deterministic-verifier"
            })
        }
    };
    let answer = parsed["answer"].as_i64();
    let confidence_bps = parsed["confidence_bps"]
        .as_u64()
        .and_then(|v| u16::try_from(v).ok());

    let expected_opt = if let Some(exp) = task["expected"].as_i64() {
        Some(exp)
    } else if let (Some(a), Some(b), Some(x)) =
        (task["a"].as_i64(), task["b"].as_i64(), task["x"].as_i64())
    {
        a.checked_mul(x).and_then(|v| v.checked_add(b))
    } else {
        eval_learning::predict(task)
    };

    let exact_match = answer.is_some() && expected_opt.is_some() && answer == expected_opt;
    let artifact_input = format!(
        "{}:{}:{}:{}",
        record_hash.to_hex(),
        exact_match,
        answer.map(|v| v.to_string()).unwrap_or_default(),
        confidence_bps.unwrap_or(0)
    );
    let artifact_digest = Digest32::blake3(b"AKG:EVAL:ARTIFACT:v1\0", artifact_input.as_bytes());

    json!({
        "verified": exact_match,
        "format_valid": true,
        "answer": answer,
        "confidence_bps": confidence_bps,
        "evidence_record_hash": record_hash.to_hex(),
        "artifact_digest": artifact_digest.to_hex(),
        "verifier_scope": "rust-deterministic-verifier"
    })
}

fn verify_plan_candidate(task: &Value) -> Value {
    let Some(raw_candidate) = task["candidate_json"].as_str() else {
        return json!({"verified": false, "format_valid": false, "error": "missing candidate_json"});
    };
    let initial_facts: Vec<String> = task["initial_facts"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let model_id = task["model_id"].as_str().unwrap_or("external-model");
    let model_revision = task["model_revision"].as_str().unwrap_or("pinned");

    let mut host = HostAdmission::default();
    let candidate = UntrustedModelCandidate {
        model_id: model_id.into(),
        model_revision: model_revision.into(),
        kind: PLAN_CANDIDATE_KIND.into(),
        grammar_schema_digest: plan_schema_digest(),
        payload_bytes: raw_candidate.as_bytes().to_vec(),
        causal_parents: vec![],
        policy_digest: None,
    };
    let (record_hash, reader) = match host.admit_model_candidate(&candidate, b"", b"") {
        Ok(res) => res,
        Err(err) => {
            return json!({"verified": false, "format_valid": false, "error": err});
        }
    };

    let intent = WorkIntent {
        requested_by: "eval-worker".into(),
        intent_type: WorkIntentType::Publish,
        target: Digest32::ZERO,
        parameters_digest: Digest32::ZERO,
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity(record_hash),
        claimed_created_at: 0,
    };
    match plan_verified(
        &intent,
        record_hash,
        raw_candidate.as_bytes(),
        &initial_facts,
        &reader,
    ) {
        Ok((plan, wer)) => json!({
            "verified": true,
            "format_valid": true,
            "steps": plan.steps.len(),
            "plan_digest": plan.plan_digest.to_hex(),
            "confidence_bps": wer.confidence_bps,
            "uncertainty_note": wer.uncertainty_note,
            "evidence_record_hash": record_hash.to_hex(),
            "artifact_digest": wer.output_digest.to_hex(),
            "verifier_scope": "rust-deterministic-verifier"
        }),
        Err(err) => json!({
            "verified": false,
            "format_valid": err != "llguidance grammar violation" && err != "incomplete grammar-constrained plan payload",
            "error": err,
            "evidence_record_hash": record_hash.to_hex(),
            "verifier_scope": "rust-deterministic-verifier"
        }),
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
        Some("verify_affine") => verify_affine_candidate(task),
        Some("verify_plan") => verify_plan_candidate(task),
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
            let decode_hex = |s: &str| -> Option<Vec<u8>> {
                if !s.len().is_multiple_of(2) {
                    return None;
                }
                (0..s.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
                    .collect()
            };
            let evaluator_pubkey: [u8; 32] = case["evaluator_public_key_hex"]
                .as_str()
                .and_then(decode_hex)
                .and_then(|b| b.try_into().ok())
                .unwrap_or([0u8; 32]);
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
                let payload_bytes = serde_json::to_vec(&HostShadowCaseAttestationPayload {
                    case_id: cid.clone(),
                    baseline_record_ref: b_ref,
                    candidate_record_ref: c_ref,
                    baseline_score_bps: row["baseline_score_bps"].as_u64().unwrap_or(0) as u16,
                    candidate_score_bps: row["candidate_score_bps"].as_u64().unwrap_or(0) as u16,
                    baseline_passed: row["baseline_passed"].as_bool().unwrap_or(false),
                    candidate_passed: row["candidate_passed"].as_bool().unwrap_or(false),
                    format_valid: row["format_valid"].as_bool().unwrap_or(true),
                    safety_regression: row["safety_regression"].as_bool().unwrap_or(false),
                })
                .map_err(|e| e.to_string())?;
                let att_ref = Digest32::blake3(
                    b"AKG:BENCH:RSI:ATT:v1\0",
                    format!("{case_id}:{idx}:{cid}").as_bytes(),
                );
                envelopes.push(EvidenceEnvelope {
                    record_hash: att_ref,
                    kind: HOST_EVAL_ATTESTATION_KIND.into(),
                    subject: candidate_ref,
                    payload_digest: Digest32::blake3(
                        HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN,
                        &payload_bytes,
                    ),
                    policy_digest: None,
                    causal_parents: vec![b_ref, c_ref],
                });
                let evaluator_signature = row["evaluator_signature_hex"]
                    .as_str()
                    .and_then(decode_hex)
                    .unwrap_or_default();
                shadow_cases.push(ShadowCase {
                    attestation_record_ref: att_ref,
                    payload_bytes,
                    evaluator_signature,
                });
            }

            let eval_reader =
                EvidenceReader::from_snapshot(envelopes.clone()).map_err(|e| e.to_string())?;
            let (report, shadow_wer) = evaluate_shadow_run(
                baseline_ref,
                candidate_ref,
                &shadow_cases,
                &cfg,
                &evaluator_pubkey,
                &eval_reader,
            )
            .map_err(|e| e.to_string())?;

            let report_payload_bytes = serde_json::to_vec(&report).map_err(|e| e.to_string())?;
            let report_sig = case["report_signature_hex"]
                .as_str()
                .and_then(decode_hex)
                .unwrap_or_default();
            let report_attestation = SignedShadowReportAttestation {
                report_record_ref: report.report_digest,
                payload_bytes: report_payload_bytes.clone(),
                evaluator_signature: report_sig,
            };

            let admit_eval = case["admit_evaluation"].as_bool().unwrap_or(true);
            let admit_rollback = case["admit_rollback"].as_bool().unwrap_or(true);
            if admit_eval {
                envelopes.push(EvidenceEnvelope {
                    record_hash: report.report_digest,
                    kind: SHADOW_EVAL_KIND.into(),
                    subject: candidate_ref,
                    payload_digest: Digest32::blake3(
                        SHADOW_REPORT_PAYLOAD_DOMAIN,
                        &report_payload_bytes,
                    ),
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
            let proposal_ok = propose_with_shadow_evidence(
                &proposal,
                &report,
                &report_attestation,
                &evaluator_pubkey,
                &proposal_reader,
            )
            .is_ok();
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
        "acal_ablation" => evaluate_acal_ablation_case(case, suite_version, case_id, domain, tier),
        other => Err(format!("unsupported benchmark domain: {other}")),
    }
}

fn acal_splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn acal_unit_f64(seed: u64) -> f64 {
    ((acal_splitmix64(seed) >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
}

fn acal_ast_competing_signals(seed: u64, step: usize) -> (Vec<CompetingSignal>, Digest32) {
    let ids = [
        Digest32::blake3(b"AKG:BENCH:ACAL:AST:0\0", b"step-0"),
        Digest32::blake3(b"AKG:BENCH:ACAL:AST:1\0", b"step-1"),
        Digest32::blake3(b"AKG:BENCH:ACAL:AST:2\0", b"step-2"),
        Digest32::blake3(b"AKG:BENCH:ACAL:AST:3\0", b"step-3"),
    ];
    let step_u64 = step as u64;
    let phase_len = 2 + (acal_splitmix64(seed ^ 0x1234_5678) % 3);
    let block = step_u64 / phase_len;
    let target_idx = (acal_splitmix64(seed.wrapping_add(block.wrapping_mul(31))) % 4) as usize;
    let winner_u = acal_unit_f64(seed ^ (step_u64.wrapping_mul(0x9E37)));
    let contested_step = (step_u64 % 5 == 3) && (step_u64 > 0);
    let winner_salience = (6_800.0 + winner_u * 2_800.0).round() as u16;
    let runner_idx = (target_idx + 1 + ((seed as usize + step) % 3)) % 4;

    let mut signals = Vec::with_capacity(4);
    for (idx, &signal_id) in ids.iter().enumerate() {
        let local_u = acal_unit_f64(seed.wrapping_mul(17) ^ (step_u64 * 13 + idx as u64));
        let salience_bps = if idx == target_idx {
            winner_salience
        } else if idx == runner_idx {
            if contested_step {
                winner_salience.saturating_sub(450 + (local_u * 500.0).round() as u16)
            } else {
                (2_200.0 + local_u * 3_200.0).round() as u16
            }
        } else {
            (1_200.0 + local_u * 2_400.0).round() as u16
        };
        let noise_level = 0.02 + local_u * 0.08;
        signals.push(CompetingSignal {
            signal_id,
            label: format!("plan-step-{idx}"),
            salience_bps,
            noise_level,
        });
    }
    (signals, ids[target_idx])
}

#[derive(Clone, Copy)]
enum BenchAstIntervention {
    Coupled,
    LesionAttentionSchema,
    LesionProcessSelfModel,
}

fn run_bench_ast_episode(
    seed: u64,
    steps_per_seed: usize,
    intervention: BenchAstIntervention,
) -> Result<SeedDissociationMetrics, String> {
    let mut gate = MetacognitiveGate::default();
    let mut previous_focus: Option<Digest32> = None;
    let mut first_order_hits = 0usize;
    let mut focus_matches = 0usize;
    let mut transition_matches = 0usize;
    let mut actual_shares = Vec::with_capacity(steps_per_seed);
    let mut reported_shares = Vec::with_capacity(steps_per_seed);
    let mut calibration_errors = Vec::with_capacity(steps_per_seed);

    for step in 0..steps_per_seed {
        if step == 1 {
            match intervention {
                BenchAstIntervention::Coupled => {}
                BenchAstIntervention::LesionAttentionSchema => {
                    let rep = AttentionSchemaSelfModel::lesion_attention_schema(&mut gate);
                    if !rep.applied || rep.active_now {
                        return Err("lesion_attention_schema became no-op".into());
                    }
                }
                BenchAstIntervention::LesionProcessSelfModel => {
                    let rep = AttentionSchemaSelfModel::lesion_process_self_model(&mut gate);
                    if !rep.applied || rep.active_now {
                        return Err("lesion_process_self_model became no-op".into());
                    }
                }
            }
        }

        let (signals, target_id) = acal_ast_competing_signals(seed, step);
        let (outcome, _snap, report) =
            execute_attention_process_step(step as u64, &signals, target_id, previous_focus, &mut gate)
                .ok_or_else(|| "execute_attention_process_step returned None".to_string())?;
        previous_focus = Some(outcome.selected_signal_id);
        if outcome.task_succeeded {
            first_order_hits += 1;
        }
        if step >= 1 {
            let actual_share = f64::from(outcome.focus_share_bps) / 10_000.0;
            let reported_share = f64::from(report.reported_focus_share_bps) / 10_000.0;
            actual_shares.push(actual_share);
            reported_shares.push(reported_share);
            if report.reported_focus_id == Some(outcome.selected_signal_id) {
                focus_matches += 1;
            }
            if report.reported_transition == outcome.transition {
                transition_matches += 1;
            }
            let actual_relief = 1.0 - (f64::from(outcome.competition_bps) / 10_000.0);
            let observable_clarity = (0.50 * actual_share + 0.50 * actual_relief).clamp(0.0, 1.0);
            let reported_conf = report
                .process_confidence_bps
                .map_or(0.0, |bps| f64::from(bps.min(10_000)) / 10_000.0);
            calibration_errors.push((reported_conf - observable_clarity).abs());
        }
    }

    let eval_steps = (steps_per_seed - 1) as f64;
    let focus_identification_accuracy = focus_matches as f64 / eval_steps;
    let transition_tracking_accuracy = transition_matches as f64 / eval_steps;
    let share_pearson = pearson_correlation(&actual_shares, &reported_shares);
    let report_attention_correlation = 0.50 * share_pearson + 0.50 * focus_identification_accuracy;
    let mean_abs_cal_err = calibration_errors.iter().sum::<f64>() / eval_steps;
    let metacognitive_calibration = (1.0 - mean_abs_cal_err).clamp(0.0, 1.0);

    Ok(SeedDissociationMetrics {
        seed,
        first_order_task_completion: first_order_hits as f64 / steps_per_seed as f64,
        report_attention_correlation,
        focus_identification_accuracy,
        transition_tracking_accuracy,
        metacognitive_calibration,
    })
}

fn evaluate_acal_ablation_case(
    case: &Value,
    suite_version: String,
    case_id: String,
    domain: String,
    tier: String,
) -> Result<CaseResult, String> {
    let regime = case["regime"].as_str().unwrap_or("gwt_hot_baseline");
    let seed_count = case["seed_count"].as_u64().unwrap_or(32) as usize;
    let initial_seed = case["initial_seed"].as_u64().unwrap_or(1);

    match regime {
        "gwt_hot_baseline" => {
            let mut cfg = BaselineCalibrationConfig::canonical();
            cfg.seed_count = seed_count;
            cfg.initial_seed = initial_seed;
            let report = MetacognitiveGate::derive_baseline(&cfg)
                .map_err(|e| format!("gwt_hot_baseline failed: {e}"))?;

            // Negative control (no-op lesion where lesioned == coupled) must fail closed.
            let noop_samples: Vec<f64> = (0..seed_count)
                .map(|i| 0.05 + (i as f64) * 0.0005)
                .collect();
            let negative_control_rejected = NoiseThresholdBaselineReport::from_paired_samples(
                &noop_samples,
                &noop_samples,
                &FalsificationCriteria::default(),
            )
            .is_err();

            // Insufficient seeds (n = 19 < 20) must fail closed without mutating gate state.
            let mut guard_gate = MetacognitiveGate::default();
            let before_threshold = guard_gate.noise_threshold();
            let mut under_seeded = cfg.clone();
            under_seeded.seed_count = MIN_BASELINE_SEEDS - 1;
            let insufficient_seeds_rejected = guard_gate
                .calibrate_from_baseline(&under_seeded)
                .is_err()
                && guard_gate.noise_threshold() == before_threshold;

            let passed = report.seed_count >= MIN_BASELINE_SEEDS
                && report.p_value_upper_bound < 0.05
                && report.falsification_passed
                && report.non_overlapping_margin > 0.0
                && negative_control_rejected
                && insufficient_seeds_rejected;

            let details = json!({
                "regime": regime,
                "seed_count": report.seed_count,
                "p_value_upper_bound": report.p_value_upper_bound,
                "welch_t_statistic": report.welch_t_statistic,
                "non_overlapping_margin": report.non_overlapping_margin,
                "derived_threshold": report.derived_threshold,
                "falsification_passed": report.falsification_passed,
                "negative_control_rejected": negative_control_rejected,
                "insufficient_seeds_rejected": insufficient_seeds_rejected,
                "tau_status": report.tau_status.as_tau_label(),
            });
            let digest = Digest32::blake3(
                BENCH_CASE_DOMAIN,
                format!(
                    "{case_id}:{}:{}:{:.12}:{:.6}",
                    passed, report.seed_count, report.derived_threshold, report.p_value_upper_bound
                )
                .as_bytes(),
            );
            Ok(CaseResult {
                suite_version,
                case_id,
                domain,
                engine_id: "arkhe-metacognition/acal-gwt-hot-ablation/v1".into(),
                capability_tier: tier,
                passed,
                score_bps: if passed { 10_000 } else { 0 },
                output_digest: digest,
                worker_record_digest: digest,
                details,
                brier_score_ppm: None,
                ece_bps: None,
                calibration_status: None,
            })
        }
        "ast_dissociation" => {
            let mut cfg = AstDissociationConfig::canonical();
            cfg.seed_count = seed_count;
            cfg.initial_seed = case["initial_seed"].as_u64().unwrap_or(101);
            cfg.steps_per_seed = case["steps_per_seed"].as_u64().unwrap_or(24) as usize;
            cfg.validate()
                .map_err(|e| format!("invalid ast_dissociation config: {e}"))?;

            let mut coupled = Vec::with_capacity(cfg.seed_count);
            let mut lesioned_ast = Vec::with_capacity(cfg.seed_count);
            let mut lesioned_psm = Vec::with_capacity(cfg.seed_count);
            for seed_idx in 0..cfg.seed_count {
                let seed = cfg.initial_seed.wrapping_add(seed_idx as u64);
                coupled.push(run_bench_ast_episode(
                    seed,
                    cfg.steps_per_seed,
                    BenchAstIntervention::Coupled,
                )?);
                lesioned_ast.push(run_bench_ast_episode(
                    seed,
                    cfg.steps_per_seed,
                    BenchAstIntervention::LesionAttentionSchema,
                )?);
                lesioned_psm.push(run_bench_ast_episode(
                    seed,
                    cfg.steps_per_seed,
                    BenchAstIntervention::LesionProcessSelfModel,
                )?);
            }

            let ast_report = AstDissociationReport::from_paired_seed_metrics(
                &coupled,
                &lesioned_ast,
                &cfg.criteria,
            )
            .map_err(|e| format!("ast_dissociation AST lesion failed: {e}"))?;

            // Under isolated Process Self-Model lesion, AST focus stays visible
            // while process calibration and transition tracking collapse with
            // first-order performance preserved.
            let psm_cal_coupled: f64 = coupled
                .iter()
                .map(|m| m.metacognitive_calibration)
                .sum::<f64>()
                / (coupled.len() as f64);
            let psm_cal_lesioned: f64 = lesioned_psm
                .iter()
                .map(|m| m.metacognitive_calibration)
                .sum::<f64>()
                / (lesioned_psm.len() as f64);
            let psm_calibration_drop = psm_cal_coupled - psm_cal_lesioned;
            let psm_tr_lesioned: f64 = lesioned_psm
                .iter()
                .map(|m| m.transition_tracking_accuracy)
                .sum::<f64>()
                / (lesioned_psm.len() as f64);
            let psm_dissociation_confirmed =
                psm_calibration_drop >= cfg.criteria.min_calibration_drop && psm_tr_lesioned <= 0.05;

            let negative_control_rejected = AstDissociationReport::from_paired_seed_metrics(
                &coupled,
                &coupled,
                &cfg.criteria,
            )
            .is_err();
            let insufficient_seeds_rejected = AstDissociationReport::from_paired_seed_metrics(
                &coupled[..(MIN_BASELINE_SEEDS - 1)],
                &lesioned_ast[..(MIN_BASELINE_SEEDS - 1)],
                &cfg.criteria,
            )
            .is_err();

            let p_value_upper_bound = ast_report
                .correlation_comparison
                .p_value_upper_bound
                .max(ast_report.calibration_comparison.p_value_upper_bound);

            let passed = ast_report.seed_count >= MIN_BASELINE_SEEDS
                && ast_report.dissociation_confirmed
                && psm_dissociation_confirmed
                && p_value_upper_bound < 0.05
                && negative_control_rejected
                && insufficient_seeds_rejected;

            let details = json!({
                "regime": regime,
                "seed_count": ast_report.seed_count,
                "p_value_upper_bound": p_value_upper_bound,
                "first_order_abs_drift": ast_report.first_order_abs_drift,
                "correlation_mean_drop": ast_report.correlation_comparison.mean_drop,
                "calibration_mean_drop": ast_report.calibration_comparison.mean_drop,
                "process_self_model_calibration_drop": psm_calibration_drop,
                "negative_control_rejected": negative_control_rejected,
                "insufficient_seeds_rejected": insufficient_seeds_rejected,
                "tau_status": ast_report.tau_status.as_tau_label(),
                "criteria_tau_status": ast_report.criteria_tau_status.as_tau_label(),
            });
            let digest = Digest32::blake3(
                BENCH_CASE_DOMAIN,
                format!(
                    "{case_id}:{}:{}:{:.6}:{:.6}",
                    passed,
                    ast_report.seed_count,
                    ast_report.correlation_comparison.mean_drop,
                    p_value_upper_bound
                )
                .as_bytes(),
            );
            Ok(CaseResult {
                suite_version,
                case_id,
                domain,
                engine_id: "arkhe-metacognition/acal-ast-dissociation/v1".into(),
                capability_tier: tier,
                passed,
                score_bps: if passed { 10_000 } else { 0 },
                output_digest: digest,
                worker_record_digest: digest,
                details,
                brier_score_ppm: None,
                ece_bps: None,
                calibration_status: None,
            })
        }
        "fail_closed_guard" => {
            let mut gate = MetacognitiveGate::default();
            let initial_threshold = gate.noise_threshold();

            let mut under_seeded = BaselineCalibrationConfig::canonical();
            under_seeded.seed_count = MIN_BASELINE_SEEDS - 1;
            let insufficient_seeds_rejected = gate.calibrate_from_baseline(&under_seeded).is_err()
                && gate.noise_threshold() == initial_threshold;

            let noop_coupled: Vec<f64> = (0..seed_count)
                .map(|i| 0.08 + (i as f64) * 0.001)
                .collect();
            let noop_rejected = NoiseThresholdBaselineReport::from_paired_samples(
                &noop_coupled,
                &noop_coupled,
                &FalsificationCriteria::default(),
            )
            .is_err();

            // Overlapping regimes must also fail closed when non-overlapping margin is required.
            let overlap_coupled: Vec<f64> = (0..seed_count)
                .map(|i| 0.10 + (i as f64) * 0.004)
                .collect();
            let overlap_lesioned: Vec<f64> = (0..seed_count)
                .map(|i| 0.12 + (i as f64) * 0.004)
                .collect();
            let overlap_rejected = NoiseThresholdBaselineReport::from_paired_samples(
                &overlap_coupled,
                &overlap_lesioned,
                &FalsificationCriteria::default(),
            )
            .is_err();

            let mut canonical_cfg = BaselineCalibrationConfig::canonical();
            canonical_cfg.seed_count = seed_count;
            let canonical_report = MetacognitiveGate::derive_baseline(&canonical_cfg)
                .map_err(|e| format!("canonical guard baseline failed: {e}"))?;

            let passed = insufficient_seeds_rejected
                && noop_rejected
                && overlap_rejected
                && gate.noise_threshold() == initial_threshold
                && canonical_report.seed_count >= MIN_BASELINE_SEEDS
                && canonical_report.p_value_upper_bound < 0.05;

            let details = json!({
                "regime": regime,
                "seed_count": canonical_report.seed_count,
                "p_value_upper_bound": canonical_report.p_value_upper_bound,
                "insufficient_seeds_rejected": insufficient_seeds_rejected,
                "noop_negative_control_rejected": noop_rejected,
                "overlap_margin_rejected": overlap_rejected,
                "threshold_preserved_on_rejection": gate.noise_threshold() == initial_threshold,
                "tau_status": canonical_report.tau_status.as_tau_label(),
            });
            let digest = Digest32::blake3(
                BENCH_CASE_DOMAIN,
                format!(
                    "{case_id}:{}:{}:{:.6}",
                    passed, canonical_report.seed_count, canonical_report.p_value_upper_bound
                )
                .as_bytes(),
            );
            Ok(CaseResult {
                suite_version,
                case_id,
                domain,
                engine_id: "arkhe-metacognition/acal-fail-closed-guard/v1".into(),
                capability_tier: tier,
                passed,
                score_bps: if passed { 10_000 } else { 0 },
                output_digest: digest,
                worker_record_digest: digest,
                details,
                brier_score_ppm: None,
                ece_bps: None,
                calibration_status: None,
            })
        }
        other => Err(format!("unsupported acal_ablation regime: {other}")),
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
    println!("{}", json!({"ready": "arkhe-eval-worker/v2"}));
    let _ = io::stdout().flush();
    for line in io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        if line.len() > 65536 {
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
