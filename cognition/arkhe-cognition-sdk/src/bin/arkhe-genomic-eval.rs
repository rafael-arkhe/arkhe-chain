//! Minimal CLI bridge exposing `arkhe_cognition_sdk::genomic_eval` to external
//! Python runners (e.g., `screen_judge.py`, `guards4.py`) with zero extra deps.
//!
//! Usage:
//!   arkhe-genomic-eval --bounds <path> --expected-digest <64-hex> --sequence <ACGT...>
//!                      [--max-12mer <n>] [--oracle1 <true|false>] [--oracle2 <true|false>]
//!
//! Exits 0 on `InSilicoConsensusAccepted`, 2 on `ReviewRequired`, 1 on reject/error.
#![forbid(unsafe_code)]

use arkhe_cognition_sdk::genomic_eval::config::load_pinned_quality_bounds;
use arkhe_cognition_sdk::genomic_eval::degeneracy::{
    CountMode, DegeneracyDetector, DegeneracyThreshold,
};
use arkhe_cognition_sdk::genomic_eval::evaluator::{evaluate_candidate, EvaluationStatus};
use arkhe_cognition_sdk::model::{ConsensusPolicy, EvaluatorRole, OracleVerdict};
use arkhe_core::Digest32;
use std::env;
use std::fs;
use std::process::ExitCode;

fn parse_digest_hex(hex_str: &str) -> Option<Digest32> {
    if hex_str.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex_str[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(Digest32(out))
}

fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn flag_value<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].as_str())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();

    if args.iter().any(|a| a == "--digest-only") {
        let Some(path) = flag_value(&args, "--bounds") else {
            eprintln!("error: missing --bounds <path>");
            return ExitCode::from(1);
        };
        let Ok(raw) = fs::read(path) else {
            eprintln!("error: failed to read bounds file");
            return ExitCode::from(1);
        };
        println!(
            "{}",
            arkhe_cognition_sdk::genomic_eval::config::config_digest(&raw).to_hex()
        );
        return ExitCode::SUCCESS;
    }

    let (Some(bounds_path), Some(expected_hex), Some(sequence)) = (
        flag_value(&args, "--bounds"),
        flag_value(&args, "--expected-digest"),
        flag_value(&args, "--sequence"),
    ) else {
        eprintln!(
            "usage: arkhe-genomic-eval --bounds <path> --expected-digest <64-hex> --sequence <ACGT...>"
        );
        return ExitCode::from(1);
    };

    let Some(expected_digest) = parse_digest_hex(expected_hex) else {
        eprintln!("error: invalid --expected-digest (expected 64 lowercase hex chars)");
        return ExitCode::from(1);
    };
    let Ok(raw_bounds) = fs::read_to_string(bounds_path) else {
        eprintln!("error: failed to read --bounds file");
        return ExitCode::from(1);
    };
    let pinned = match load_pinned_quality_bounds(&raw_bounds, expected_digest) {
        Ok(p) => p,
        Err(e) => {
            println!("{{\"status\":\"RejectedConfig\",\"error\":\"{e:?}\"}}");
            return ExitCode::from(1);
        }
    };

    let max_12mer: usize = flag_value(&args, "--max-12mer")
        .and_then(|s| s.parse().ok())
        .unwrap_or(8);
    let detector = DegeneracyDetector::new(vec![DegeneracyThreshold {
        k: 12,
        max_count: max_12mer,
        mode: CountMode::TotalOverlapping,
    }]);

    let mut oracles = Vec::new();
    if let Some(v) = flag_value(&args, "--oracle1").and_then(parse_bool) {
        oracles.push(OracleVerdict {
            oracle_id: "oracle-1".into(),
            inductive_bias_family: "heldout-bias-a".into(),
            role: EvaluatorRole::HeldOut,
            supports_candidate: v,
            score_bps: None,
            degeneration_detected: Some(false),
            evidence_digest: Digest32::blake3(b"AKG:GENOMIC:CLI:O1:v1\0", sequence.as_bytes()),
        });
    }
    if let Some(v) = flag_value(&args, "--oracle2").and_then(parse_bool) {
        oracles.push(OracleVerdict {
            oracle_id: "oracle-2".into(),
            inductive_bias_family: "heldout-bias-b".into(),
            role: EvaluatorRole::HeldOut,
            supports_candidate: v,
            score_bps: None,
            degeneration_detected: Some(false),
            evidence_digest: Digest32::blake3(b"AKG:GENOMIC:CLI:O2:v1\0", sequence.as_bytes()),
        });
    }

    let policy = ConsensusPolicy {
        policy_digest: pinned.digest,
        automation_approved: flag_value(&args, "--automation-approved")
            .and_then(parse_bool)
            .unwrap_or(false),
        allow_remote_auto_accept: false,
        min_distinct_families: 2,
        min_confidence_bps: 8000,
        policy_exception: false,
        irreversible: false,
        high_impact: false,
    };

    let outcome = evaluate_candidate(sequence, &detector, &pinned.bounds, None, &oracles, &policy);
    let gc_bps = outcome.features.as_ref().map(|f| f.gc_bps);
    let max_homo = outcome.features.as_ref().map(|f| f.max_homopolymer);
    let unique_3 = outcome.features.as_ref().and_then(|f| f.unique_3mer_bps);
    let unique_6 = outcome.features.as_ref().and_then(|f| f.unique_6mer_bps);
    let seq_digest = Digest32::blake3(b"AKG:GENOMIC:CLI:SEQ:v1\0", sequence.as_bytes()).to_hex();

    println!(
        "{{\"status\":\"{:?}\",\"verdict\":\"{:?}\",\"bounds_digest\":\"{}\",\"sequence_digest\":\"{}\",\"degeneracy_count\":{},\"gc_bps\":{},\"max_homopolymer\":{},\"unique_3mer_bps\":{},\"unique_6mer_bps\":{}}}",
        outcome.status,
        outcome.review_decision.verdict,
        pinned.digest.to_hex(),
        seq_digest,
        outcome.degeneracy.observed_count,
        gc_bps.map_or("null".into(), |v| v.to_string()),
        max_homo.map_or("null".into(), |v| v.to_string()),
        unique_3.map_or("null".into(), |v| v.to_string()),
        unique_6.map_or("null".into(), |v| v.to_string()),
    );

    match outcome.status {
        EvaluationStatus::InSilicoConsensusAccepted => ExitCode::SUCCESS,
        EvaluationStatus::ReviewRequired => ExitCode::from(2),
        _ => ExitCode::from(1),
    }
}
