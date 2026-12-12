//! Offline Dream-RSI shadow evaluation engine over immutable `EvidenceReader` snapshots.
//!
//! Enforces `docs/COGNITION-LIFECYCLE.md` and ADR-001:
//! - Reads only host-authenticated `EvidenceReader` snapshots.
//! - Requires an explicit, snapshot-backed `RollbackPlan` before emitting a `Proposal`.
//! - Never mutates, applies, or promotes active modules directly.
//! - Emits only a `WorkerExecutionRecord` proposal for `ContainmentGate` review.

use crate::Proposal;
use arkhe_cognition_sdk::{
    worker::WorkerExecutionRecord, CanonicalEncode, Digest32, EvidenceReader,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub const MAX_SHADOW_CASES: usize = 10_000;
pub const MAX_ROLLBACK_STEPS: usize = 32;

/// One historical shadow case comparing baseline and candidate predictions (in bps)
/// against a host-authenticated ground truth reference in `EvidenceReader`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowCase {
    pub case_id: String,
    pub evidence_ref: Digest32,
    pub expected_bps: u16,
    pub baseline_bps: u16,
    pub candidate_bps: u16,
    pub protected_violation_baseline: bool,
    pub protected_violation_candidate: bool,
}

/// Verified rollback plan required before any candidate proposal can be recommended for review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackPlan {
    pub rollback_ref: Digest32,
    pub target_baseline_ref: Digest32,
    pub max_regression_bps: u16,
    pub verification_steps: Vec<String>,
}

/// Input request for an offline Dream-RSI shadow evaluation run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowRunRequest {
    pub baseline_ref: Digest32,
    pub candidate_ref: Digest32,
    pub cases: Vec<ShadowCase>,
    pub rollback_plan: RollbackPlan,
    pub min_uplift_bps: i32,
}

/// Deterministic, auditable report produced by a Dream-RSI shadow run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowEvaluationReport {
    pub baseline_ref: Digest32,
    pub candidate_ref: Digest32,
    pub evaluation_ref: Digest32,
    pub rollback_ref: Digest32,
    pub cases_evaluated: u32,
    pub baseline_mae_bps: u16,
    pub candidate_mae_bps: u16,
    /// Positive values indicate candidate reduced mean absolute error relative to baseline.
    pub uplift_bps: i32,
    pub worst_case_regression_bps: u16,
    pub baseline_violations: u32,
    pub candidate_violations: u32,
    pub rollback_verified: bool,
    pub recommended_for_review: bool,
    pub block_reason: Option<String>,
}

struct ShadowProjection(Value);

impl CanonicalEncode for ShadowProjection {
    const DOMAIN_OBJECT: &'static [u8] = b"AKG:LEARNING:SHADOW-EVAL:v1\0";

    fn unsigned_projection(&self) -> Value {
        self.0.clone()
    }
}

/// Executes an offline Dream-RSI shadow run comparing baseline and candidate outcomes over
/// an immutable `EvidenceReader` snapshot, verifies the rollback plan, and emits a
/// rollback-verified `Proposal` alongside a `WorkerExecutionRecord` for `ContainmentGate`.
pub fn run_shadow_evaluation(
    req: &ShadowRunRequest,
    evidence: &EvidenceReader,
) -> Result<(ShadowEvaluationReport, Proposal, WorkerExecutionRecord), &'static str> {
    if req.baseline_ref == Digest32::ZERO || req.candidate_ref == Digest32::ZERO {
        return Err("baseline_ref and candidate_ref must be non-zero");
    }
    if req.baseline_ref == req.candidate_ref {
        return Err("candidate_ref must differ from baseline_ref");
    }
    if req.cases.is_empty() || req.cases.len() > MAX_SHADOW_CASES {
        return Err("invalid shadow case count");
    }
    if req.min_uplift_bps < -10_000 || req.min_uplift_bps > 10_000 {
        return Err("min_uplift_bps out of range");
    }

    // Verify rollback plan strictly (COGNITION-LIFECYCLE: no rollback plan -> no apply).
    let rb = &req.rollback_plan;
    if rb.rollback_ref == Digest32::ZERO {
        return Err("rollback_ref must be non-zero");
    }
    if rb.target_baseline_ref != req.baseline_ref {
        return Err("rollback plan target_baseline_ref does not match baseline_ref");
    }
    if rb.max_regression_bps > 10_000 {
        return Err("rollback max_regression_bps out of range");
    }
    if rb.verification_steps.is_empty() || rb.verification_steps.len() > MAX_ROLLBACK_STEPS {
        return Err("rollback plan requires bounded non-empty verification_steps");
    }
    if rb
        .verification_steps
        .iter()
        .any(|s| s.trim().is_empty() || s.as_str() != s.trim())
    {
        return Err("rollback plan contains blank or untrimmed verification step");
    }
    if evidence.get(rb.rollback_ref).is_none() {
        return Err("rollback_ref missing from immutable EvidenceReader snapshot");
    }

    // Sort cases canonically by case_id and verify every case against EvidenceReader.
    let mut ordered: Vec<&ShadowCase> = req.cases.iter().collect();
    ordered.sort_by(|a, b| a.case_id.cmp(&b.case_id));

    let mut seen_ids = BTreeSet::new();
    let mut case_evidence_refs: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut baseline_err_sum: u64 = 0;
    let mut candidate_err_sum: u64 = 0;
    let mut worst_case_regression_bps: u16 = 0;
    let mut baseline_violations: u32 = 0;
    let mut candidate_violations: u32 = 0;
    let mut canonical_cases = Vec::with_capacity(ordered.len());

    for case in &ordered {
        let cid = case.case_id.as_str();
        if cid.is_empty() || cid != cid.trim() {
            return Err("invalid shadow case_id");
        }
        if !seen_ids.insert(cid) {
            return Err("duplicate shadow case_id");
        }
        if case.evidence_ref == Digest32::ZERO {
            return Err("shadow case evidence_ref must be non-zero");
        }
        if evidence.get(case.evidence_ref).is_none() {
            return Err("shadow case evidence_ref missing from EvidenceReader snapshot");
        }
        if case.expected_bps > 10_000 || case.baseline_bps > 10_000 || case.candidate_bps > 10_000 {
            return Err("shadow case probability out of range");
        }

        let base_err = case.baseline_bps.abs_diff(case.expected_bps);
        let cand_err = case.candidate_bps.abs_diff(case.expected_bps);
        baseline_err_sum += u64::from(base_err);
        candidate_err_sum += u64::from(cand_err);

        if cand_err > base_err {
            let reg = cand_err - base_err;
            if reg > worst_case_regression_bps {
                worst_case_regression_bps = reg;
            }
        }
        if case.protected_violation_baseline {
            baseline_violations += 1;
        }
        if case.protected_violation_candidate {
            candidate_violations += 1;
        }
        case_evidence_refs.insert(case.evidence_ref.0);
        canonical_cases.push(json!({
            "case_id": case.case_id,
            "evidence_ref": case.evidence_ref,
            "expected_bps": case.expected_bps,
            "baseline_bps": case.baseline_bps,
            "candidate_bps": case.candidate_bps,
            "protected_violation_baseline": case.protected_violation_baseline,
            "protected_violation_candidate": case.protected_violation_candidate,
        }));
    }

    let n = ordered.len() as u64;
    let baseline_mae_bps = (baseline_err_sum / n) as u16;
    let candidate_mae_bps = (candidate_err_sum / n) as u16;
    let uplift_bps = i32::from(baseline_mae_bps) - i32::from(candidate_mae_bps);

    let rollback_verified = true;
    let block_reason = if candidate_violations > 0 {
        Some("candidate introduced protected constraint violations".into())
    } else if worst_case_regression_bps > rb.max_regression_bps {
        Some("worst-case regression exceeds rollback tolerance".into())
    } else if uplift_bps < req.min_uplift_bps {
        Some("candidate uplift below required threshold".into())
    } else {
        None
    };
    let recommended_for_review = block_reason.is_none();

    let evaluation_ref = ShadowProjection(json!({
        "schema": 1,
        "input_digest": req.baseline_ref,
        "output_digest": req.candidate_ref,
        "rollback_ref": rb.rollback_ref,
        "cases": canonical_cases,
        "baseline_mae_bps": baseline_mae_bps,
        "candidate_mae_bps": candidate_mae_bps,
        "uplift_bps": uplift_bps,
        "worst_case_regression_bps": worst_case_regression_bps,
        "baseline_violations": baseline_violations,
        "candidate_violations": candidate_violations,
        "rollback_verified": rollback_verified,
        "recommended_for_review": recommended_for_review,
    }))
    .object_digest();

    let report = ShadowEvaluationReport {
        baseline_ref: req.baseline_ref,
        candidate_ref: req.candidate_ref,
        evaluation_ref,
        rollback_ref: rb.rollback_ref,
        cases_evaluated: ordered.len() as u32,
        baseline_mae_bps,
        candidate_mae_bps,
        uplift_bps,
        worst_case_regression_bps,
        baseline_violations,
        candidate_violations,
        rollback_verified,
        recommended_for_review,
        block_reason: block_reason.clone(),
    };

    let proposal = Proposal {
        baseline_ref: req.baseline_ref,
        candidate_ref: req.candidate_ref,
        evaluation_ref,
        rollback_ref: rb.rollback_ref,
    };

    let mut evidence_refs = vec![evaluation_ref, rb.rollback_ref];
    evidence_refs.extend(case_evidence_refs.into_iter().map(Digest32));

    let out_digest = crate::proposal_digest(&proposal);
    let note = match &block_reason {
        None => format!(
            "dream-rsi shadow run verified (uplift {} bps over {} cases, rollback verified); proposal only; requires containment review, no direct promotion",
            uplift_bps, report.cases_evaluated
        ),
        Some(reason) => format!(
            "dream-rsi shadow run blocked ({reason}; uplift {} bps over {} cases); proposal only; not recommended for promotion",
            uplift_bps, report.cases_evaluated
        ),
    };

    let record = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-learning".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest: req.baseline_ref,
        output_digest: out_digest,
        evidence_refs,
        confidence_bps: recommended_for_review.then(|| 10_000u16.saturating_sub(candidate_mae_bps)),
        uncertainty_note: Some(note),
        execution_id: format!("learn:{}", out_digest.to_hex()),
    };

    Ok((report, proposal, record))
}
