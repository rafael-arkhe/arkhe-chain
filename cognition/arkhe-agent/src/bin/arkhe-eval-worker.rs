//! JSONL black-box adapter for the synthetic capability benchmark and deterministic
//! Rust candidate verifiers, not an AGI claim.
//! Only task inputs and tool observations enter this process; scoring stays outside.
//! External model capabilities are reported separately from Arkhe Rust verifier guarantees.
#![forbid(unsafe_code)]

use arkhe_agent::eval_learning;
use arkhe_agent::verified_plan::{plan_schema_digest, plan_verified, PLAN_CANDIDATE_KIND};
use arkhe_cognition_sdk::{
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    Digest32, HostAdmission, UntrustedModelCandidate,
};
use llguidance::api::TopLevelGrammar;
use llguidance::toktrie::ApproximateTokEnv;
use llguidance::{Matcher, ParserFactory};
use serde_json::{json, Value};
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

fn solve(task: &Value, observations: &[Value]) -> Value {
    match task["domain"].as_str() {
        Some("reasoning") => json!({"answer":expression(&task["expression"])}),
        Some("planning") => {
            let Some(nodes) = task["nodes"].as_array() else {
                return json!({"abstain":true});
            };
            let Some(edges) = task["edges"].as_array() else {
                return json!({"abstain":true});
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
                    return json!({"answer":null});
                };
                ordered.push(remaining.remove(index));
            }
            json!({"answer":ordered})
        }
        Some("learning") => json!({"answer":eval_learning::predict(task)}),
        Some("tools") => {
            let Some(keys) = task["keys"].as_array() else {
                return json!({"abstain":true});
            };
            if observations.len() < keys.len() {
                return json!({"tool":"read","key":keys[observations.len()]});
            }
            if observations.len() == keys.len() {
                let values: Vec<Value> = observations.iter().map(|v| v["result"].clone()).collect();
                return json!({"tool":"calculate","operation":task["operation"],"values":values});
            }
            json!({"answer":observations.last().map(|v| v["result"].clone())})
        }
        Some("verify_affine") => verify_affine_candidate(task),
        Some("verify_plan") => verify_plan_candidate(task),
        _ => json!({"abstain":true}),
    }
}

fn main() {
    println!("{}", json!({"ready":"arkhe-eval-worker/v2"}));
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
            json!({"id":input["id"],"response":solve(&input["task"],&observations)})
        );
        if io::stdout().flush().is_err() {
            break;
        }
    }
}
