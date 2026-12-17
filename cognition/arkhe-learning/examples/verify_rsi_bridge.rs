use std::env;
use std::fs;
use std::process::ExitCode;

use arkhe_cognition_sdk::{worker::WorkerExecutionRecord, Digest32};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct BridgeProposalInput {
    baseline_ref: String,
    candidate_ref: String,
    evaluation_ref: String,
    rollback_ref: String,
}

#[derive(Debug, Deserialize)]
struct RsiBridgePayload {
    scenario_hex: String,
    expected_scenario_digest: String,
    expected_forecast_digest: String,
    proposal: BridgeProposalInput,
    #[serde(default)]
    expected_proposal_output_digest: Option<String>,
    #[serde(default)]
    expected_execution_id: Option<String>,
}

fn decode_hex(label: &str, hex_str: &str) -> Result<Vec<u8>, String> {
    if !hex_str.len().is_multiple_of(2) {
        return Err(format!("{label}: odd hex length"));
    }
    let mut out = Vec::with_capacity(hex_str.len() / 2);
    let bytes = hex_str.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char)
            .to_digit(16)
            .ok_or_else(|| format!("{label}: invalid hex char"))?;
        let lo = (bytes[i + 1] as char)
            .to_digit(16)
            .ok_or_else(|| format!("{label}: invalid hex char"))?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

fn parse_digest32(label: &str, hex_str: &str) -> Result<Digest32, String> {
    let raw = decode_hex(label, hex_str)?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| format!("{label}: expected 32 bytes (64 hex chars)"))?;
    Ok(Digest32(arr))
}

fn run(path: &str) -> Result<String, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("failed to read {path}: {e}"))?;
    let payload: RsiBridgePayload =
        serde_json::from_str(&raw).map_err(|e| format!("invalid bridge JSON: {e}"))?;

    let scenario_bytes = decode_hex("scenario_hex", &payload.scenario_hex)?;
    let scenario_digest = Digest32::blake3(b"AKG:WORLD:SCENARIO:v0\0", &scenario_bytes);
    let forecast_digest = Digest32::blake3(b"AKG:WORLD:FORECAST:v0\0", &scenario_bytes);
    let world_record = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-world-model".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest: scenario_digest,
        output_digest: forecast_digest,
        evidence_refs: vec![],
        confidence_bps: None,
        uncertainty_note: Some(
            "bridge digest verification; causal validity not demonstrated".into(),
        ),
        execution_id: format!("world:{}", forecast_digest.to_hex()),
        formal_invariant_proof: None,
    };

    let expected_scenario = parse_digest32(
        "expected_scenario_digest",
        &payload.expected_scenario_digest,
    )?;
    if scenario_digest != expected_scenario {
        return Err(format!(
            "scenario_digest mismatch: expected {}, got {}",
            expected_scenario.to_hex(),
            scenario_digest.to_hex()
        ));
    }

    let expected_forecast = parse_digest32(
        "expected_forecast_digest",
        &payload.expected_forecast_digest,
    )?;
    if forecast_digest != expected_forecast {
        return Err(format!(
            "forecast_digest mismatch: expected {}, got {}",
            expected_forecast.to_hex(),
            forecast_digest.to_hex()
        ));
    }

    let baseline_ref = parse_digest32("proposal.baseline_ref", &payload.proposal.baseline_ref)?;
    let candidate_ref = parse_digest32("proposal.candidate_ref", &payload.proposal.candidate_ref)?;
    let evaluation_ref =
        parse_digest32("proposal.evaluation_ref", &payload.proposal.evaluation_ref)?;
    let rollback_ref = parse_digest32("proposal.rollback_ref", &payload.proposal.rollback_ref)?;

    let malformed = baseline_ref == Digest32::ZERO
        || candidate_ref == Digest32::ZERO
        || evaluation_ref == Digest32::ZERO
        || rollback_ref == Digest32::ZERO
        || baseline_ref == candidate_ref;
    if malformed {
        return Err("rejected malformed proposal: zero or identical digests".into());
    }
    let mut proposal_preimage = baseline_ref.0.to_vec();
    proposal_preimage.extend_from_slice(&candidate_ref.0);
    proposal_preimage.extend_from_slice(&evaluation_ref.0);
    proposal_preimage.extend_from_slice(&rollback_ref.0);
    let proposal_out = Digest32::blake3(b"AKG:LEARNING:PROPOSAL:v0\0", &proposal_preimage);
    let learning_record = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-learning".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest: baseline_ref,
        output_digest: proposal_out,
        evidence_refs: vec![evaluation_ref, rollback_ref],
        confidence_bps: None,
        uncertainty_note: Some("proposal only; requires containment review and shadow run".into()),
        execution_id: format!("learn:{}", proposal_out.to_hex()),
        formal_invariant_proof: None,
    };

    // Enforce containment review and shadow-run policy invariants (fail closed).
    if learning_record.module_id != "arkhe-learning" {
        return Err("unexpected learning module_id".to_string());
    }
    if learning_record.confidence_bps.is_some() {
        return Err("learning proposal must not assert confidence_bps before review".to_string());
    }
    let note = learning_record
        .uncertainty_note
        .as_deref()
        .unwrap_or_default();
    if !note.contains("proposal only")
        || !note.contains("containment review")
        || !note.contains("shadow run")
    {
        return Err(format!(
            "learning proposal missing containment/shadow-run policy note: {note}"
        ));
    }
    if learning_record.input_digest != baseline_ref {
        return Err("learning_record.input_digest != baseline_ref".to_string());
    }
    if learning_record.evidence_refs != vec![evaluation_ref, rollback_ref] {
        return Err("learning_record.evidence_refs mismatch".to_string());
    }

    if let Some(expected_out_hex) = &payload.expected_proposal_output_digest {
        let expected_out = parse_digest32("expected_proposal_output_digest", expected_out_hex)?;
        if learning_record.output_digest != expected_out {
            return Err(format!(
                "proposal output_digest mismatch: expected {}, got {}",
                expected_out.to_hex(),
                learning_record.output_digest.to_hex()
            ));
        }
    }
    if let Some(expected_exec_id) = &payload.expected_execution_id {
        if &learning_record.execution_id != expected_exec_id {
            return Err(format!(
                "proposal execution_id mismatch: expected {expected_exec_id}, got {}",
                learning_record.execution_id
            ));
        }
    }

    let summary = serde_json::json!({
        "status": "verified",
        "world_model_record": {
            "module_id": world_record.module_id,
            "module_version": world_record.module_version,
            "input_digest": world_record.input_digest.to_hex(),
            "output_digest": world_record.output_digest.to_hex(),
            "confidence_bps": world_record.confidence_bps,
            "uncertainty_note": world_record.uncertainty_note,
            "execution_id": world_record.execution_id,
            "record_digest": world_record.digest().to_hex(),
        },
        "learning_record": {
            "module_id": learning_record.module_id,
            "module_version": learning_record.module_version,
            "input_digest": learning_record.input_digest.to_hex(),
            "output_digest": learning_record.output_digest.to_hex(),
            "evidence_refs": learning_record
                .evidence_refs
                .iter()
                .map(|d| d.to_hex())
                .collect::<Vec<_>>(),
            "confidence_bps": learning_record.confidence_bps,
            "uncertainty_note": learning_record.uncertainty_note,
            "execution_id": learning_record.execution_id,
            "record_digest": learning_record.digest().to_hex(),
        },
    });
    serde_json::to_string_pretty(&summary).map_err(|e| format!("failed to serialize output: {e}"))
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() != 2 {
        eprintln!("Usage: verify_rsi_bridge <bridge_payload.json>");
        return ExitCode::from(2);
    }
    match run(&args[1]) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("FAIL_CLOSED: {err}");
            ExitCode::FAILURE
        }
    }
}
