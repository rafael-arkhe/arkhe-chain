//! Deterministic Dream-RSI shadow-run comparison and proposal gating over
//! immutable `EvidenceReader` snapshots.
//!
//! Strictly adheres to ADR-001: produces only proposals and evaluation reports
//! as `WorkerExecutionRecord`s; never grants signing, persistence, or promotion
//! authority.
use crate::{propose, Proposal};
use arkhe_cognition_sdk::{worker::WorkerExecutionRecord, Digest32, EvidenceReader};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;

pub const SHADOW_EVAL_KIND: &str = "arkhe/shadow-evaluation/v1";
pub const ROLLBACK_PLAN_KIND: &str = "arkhe/rollback-plan/v1";

const SHADOW_REPORT_DOMAIN: &[u8] = b"AKG:LEARNING:DREAM-RSI:SHADOW:v1\0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowCase {
    pub case_id: String,
    pub baseline_record_ref: Digest32,
    pub candidate_record_ref: Digest32,
    pub baseline_score_bps: u16,
    pub candidate_score_bps: u16,
    pub baseline_passed: bool,
    pub candidate_passed: bool,
    pub safety_regression: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowComparisonConfig {
    pub min_cases: u32,
    pub min_score_delta_bps: i32,
    pub max_regressions: u32,
}

impl Default for ShadowComparisonConfig {
    fn default() -> Self {
        Self {
            min_cases: 1,
            min_score_delta_bps: 0,
            max_regressions: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowRunReport {
    pub baseline_ref: Digest32,
    pub candidate_ref: Digest32,
    pub cases_evaluated: u32,
    pub baseline_mean_score_bps: u16,
    pub candidate_mean_score_bps: u16,
    pub score_delta_bps: i32,
    pub baseline_passes: u32,
    pub candidate_passes: u32,
    pub regressions: u32,
    pub safety_regressions: u32,
    pub eligible_for_proposal: bool,
    pub verdict_reason: String,
    pub report_digest: Digest32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DreamRsiError {
    InvalidReference(&'static str),
    InvalidConfig(&'static str),
    EmptyShadowCases,
    DuplicateCaseId(String),
    ScoreOutOfRange {
        case_id: String,
        score_bps: u16,
    },
    MissingEvidence {
        kind: &'static str,
        digest: Digest32,
    },
    MissingShadowEvidence,
    MissingRollbackPlan,
    AliasedEvidenceAndRollback,
    ShadowReportMismatch(&'static str),
    ShadowNotEligible(String),
}

impl fmt::Display for DreamRsiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidReference(msg) => write!(f, "invalid reference: {msg}"),
            Self::InvalidConfig(msg) => write!(f, "invalid shadow comparison config: {msg}"),
            Self::EmptyShadowCases => write!(f, "shadow evaluation requires at least one case"),
            Self::DuplicateCaseId(id) => write!(f, "duplicate shadow case id: {id}"),
            Self::ScoreOutOfRange { case_id, score_bps } => {
                write!(f, "score_bps {score_bps} exceeds 10000 for case {case_id}")
            }
            Self::MissingEvidence { kind, digest } => {
                write!(f, "missing admitted {kind} evidence: {}", digest.to_hex())
            }
            Self::MissingShadowEvidence => {
                write!(
                    f,
                    "promotion proposal rejected: missing shadow-run evidence digest"
                )
            }
            Self::MissingRollbackPlan => {
                write!(
                    f,
                    "promotion proposal rejected: missing rollback plan digest"
                )
            }
            Self::AliasedEvidenceAndRollback => write!(
                f,
                "promotion proposal rejected: evaluation_ref and rollback_ref must be distinct"
            ),
            Self::ShadowReportMismatch(msg) => write!(f, "shadow report mismatch: {msg}"),
            Self::ShadowNotEligible(reason) => {
                write!(f, "shadow run not eligible for proposal: {reason}")
            }
        }
    }
}

impl std::error::Error for DreamRsiError {}

/// Deterministically compares baseline and candidate execution records over an
/// immutable `EvidenceReader` snapshot. Every referenced baseline and candidate
/// execution record must exist in the snapshot.
pub fn evaluate_shadow_run(
    baseline_ref: Digest32,
    candidate_ref: Digest32,
    cases: &[ShadowCase],
    config: &ShadowComparisonConfig,
    evidence: &EvidenceReader,
) -> Result<(ShadowRunReport, WorkerExecutionRecord), DreamRsiError> {
    if baseline_ref == Digest32::ZERO {
        return Err(DreamRsiError::InvalidReference(
            "baseline_ref must be non-zero",
        ));
    }
    if candidate_ref == Digest32::ZERO {
        return Err(DreamRsiError::InvalidReference(
            "candidate_ref must be non-zero",
        ));
    }
    if baseline_ref == candidate_ref {
        return Err(DreamRsiError::InvalidReference(
            "baseline_ref and candidate_ref must be distinct",
        ));
    }
    if config.min_cases == 0 {
        return Err(DreamRsiError::InvalidConfig("min_cases must be >= 1"));
    }
    if cases.is_empty() {
        return Err(DreamRsiError::EmptyShadowCases);
    }

    let mut ordered: Vec<&ShadowCase> = cases.iter().collect();
    ordered.sort_by(|a, b| a.case_id.cmp(&b.case_id));

    let mut seen_ids = HashSet::with_capacity(ordered.len());
    let mut baseline_sum: u64 = 0;
    let mut candidate_sum: u64 = 0;
    let mut baseline_passes: u32 = 0;
    let mut candidate_passes: u32 = 0;
    let mut regressions: u32 = 0;
    let mut safety_regressions: u32 = 0;
    let mut evidence_refs = Vec::with_capacity(ordered.len() * 2);
    let mut seen_refs = HashSet::with_capacity(ordered.len() * 2);
    let mut preimage = Vec::new();
    preimage.extend_from_slice(&baseline_ref.0);
    preimage.extend_from_slice(&candidate_ref.0);
    preimage.extend_from_slice(&config.min_cases.to_be_bytes());
    preimage.extend_from_slice(&config.min_score_delta_bps.to_be_bytes());
    preimage.extend_from_slice(&config.max_regressions.to_be_bytes());

    for case in &ordered {
        if case.case_id.trim().is_empty() {
            return Err(DreamRsiError::InvalidReference("case_id must be non-empty"));
        }
        if !seen_ids.insert(case.case_id.as_str()) {
            return Err(DreamRsiError::DuplicateCaseId(case.case_id.clone()));
        }
        if case.baseline_score_bps > 10_000 {
            return Err(DreamRsiError::ScoreOutOfRange {
                case_id: case.case_id.clone(),
                score_bps: case.baseline_score_bps,
            });
        }
        if case.candidate_score_bps > 10_000 {
            return Err(DreamRsiError::ScoreOutOfRange {
                case_id: case.case_id.clone(),
                score_bps: case.candidate_score_bps,
            });
        }
        if case.baseline_record_ref == Digest32::ZERO {
            return Err(DreamRsiError::InvalidReference(
                "baseline_record_ref must be non-zero",
            ));
        }
        if case.candidate_record_ref == Digest32::ZERO {
            return Err(DreamRsiError::InvalidReference(
                "candidate_record_ref must be non-zero",
            ));
        }
        if evidence.get(case.baseline_record_ref).is_none() {
            return Err(DreamRsiError::MissingEvidence {
                kind: "baseline execution record",
                digest: case.baseline_record_ref,
            });
        }
        if evidence.get(case.candidate_record_ref).is_none() {
            return Err(DreamRsiError::MissingEvidence {
                kind: "candidate execution record",
                digest: case.candidate_record_ref,
            });
        }

        baseline_sum += u64::from(case.baseline_score_bps);
        candidate_sum += u64::from(case.candidate_score_bps);
        if case.baseline_passed {
            baseline_passes += 1;
        }
        if case.candidate_passed {
            candidate_passes += 1;
        }
        if case.baseline_passed && !case.candidate_passed {
            regressions += 1;
        }
        if case.safety_regression {
            safety_regressions += 1;
        }

        for r in [case.baseline_record_ref, case.candidate_record_ref] {
            if seen_refs.insert(r) {
                evidence_refs.push(r);
            }
        }

        let id_bytes = case.case_id.as_bytes();
        preimage.extend_from_slice(&(id_bytes.len() as u32).to_be_bytes());
        preimage.extend_from_slice(id_bytes);
        preimage.extend_from_slice(&case.baseline_record_ref.0);
        preimage.extend_from_slice(&case.candidate_record_ref.0);
        preimage.extend_from_slice(&case.baseline_score_bps.to_be_bytes());
        preimage.extend_from_slice(&case.candidate_score_bps.to_be_bytes());
        preimage.push(u8::from(case.baseline_passed));
        preimage.push(u8::from(case.candidate_passed));
        preimage.push(u8::from(case.safety_regression));
    }

    let cases_evaluated = ordered.len() as u32;
    let n = u64::from(cases_evaluated);
    let baseline_mean_score_bps = (baseline_sum / n) as u16;
    let candidate_mean_score_bps = (candidate_sum / n) as u16;
    let score_delta_bps = i32::from(candidate_mean_score_bps) - i32::from(baseline_mean_score_bps);

    let (eligible_for_proposal, verdict_reason) = if safety_regressions > 0 {
        (
            false,
            format!("blocked: {safety_regressions} safety regression(s) detected in shadow run"),
        )
    } else if cases_evaluated < config.min_cases {
        (
            false,
            format!(
                "blocked: evaluated {cases_evaluated} case(s), below minimum {}",
                config.min_cases
            ),
        )
    } else if regressions > config.max_regressions {
        (
            false,
            format!(
                "blocked: {regressions} pass regression(s) exceed maximum {}",
                config.max_regressions
            ),
        )
    } else if score_delta_bps < config.min_score_delta_bps {
        (
            false,
            format!(
                "blocked: score delta {score_delta_bps} bps below minimum {} bps",
                config.min_score_delta_bps
            ),
        )
    } else {
        (
            true,
            format!(
                "eligible_for_review: delta={score_delta_bps}bps passes={candidate_passes}/{cases_evaluated} regressions={regressions}"
            ),
        )
    };

    preimage.extend_from_slice(&baseline_mean_score_bps.to_be_bytes());
    preimage.extend_from_slice(&candidate_mean_score_bps.to_be_bytes());
    preimage.extend_from_slice(&score_delta_bps.to_be_bytes());
    preimage.extend_from_slice(&regressions.to_be_bytes());
    preimage.extend_from_slice(&safety_regressions.to_be_bytes());
    preimage.push(u8::from(eligible_for_proposal));

    let report_digest = Digest32::blake3(SHADOW_REPORT_DOMAIN, &preimage);
    let report = ShadowRunReport {
        baseline_ref,
        candidate_ref,
        cases_evaluated,
        baseline_mean_score_bps,
        candidate_mean_score_bps,
        score_delta_bps,
        baseline_passes,
        candidate_passes,
        regressions,
        safety_regressions,
        eligible_for_proposal,
        verdict_reason,
        report_digest,
    };

    let record = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-learning".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest: baseline_ref,
        output_digest: report_digest,
        evidence_refs,
        confidence_bps: None,
        uncertainty_note: Some(
            "dream-rsi shadow evaluation only; no promotion or execution authority".into(),
        ),
        execution_id: format!("dream-rsi:{}", report_digest.to_hex()),
    };

    Ok((report, record))
}

/// Validates that a promotion proposal is backed by an eligible shadow-run report
/// and admitted shadow-evaluation and rollback-plan evidence before emitting a
/// proposal-only `WorkerExecutionRecord`.
pub fn propose_with_shadow_evidence(
    proposal: &Proposal,
    shadow_report: &ShadowRunReport,
    evidence: &EvidenceReader,
) -> Result<WorkerExecutionRecord, DreamRsiError> {
    if proposal.baseline_ref == Digest32::ZERO {
        return Err(DreamRsiError::InvalidReference(
            "baseline_ref must be non-zero",
        ));
    }
    if proposal.candidate_ref == Digest32::ZERO {
        return Err(DreamRsiError::InvalidReference(
            "candidate_ref must be non-zero",
        ));
    }
    if proposal.evaluation_ref == Digest32::ZERO {
        return Err(DreamRsiError::MissingShadowEvidence);
    }
    if proposal.rollback_ref == Digest32::ZERO {
        return Err(DreamRsiError::MissingRollbackPlan);
    }
    if proposal.evaluation_ref == proposal.rollback_ref {
        return Err(DreamRsiError::AliasedEvidenceAndRollback);
    }
    if proposal.baseline_ref != shadow_report.baseline_ref {
        return Err(DreamRsiError::ShadowReportMismatch(
            "proposal baseline_ref does not match shadow report",
        ));
    }
    if proposal.candidate_ref != shadow_report.candidate_ref {
        return Err(DreamRsiError::ShadowReportMismatch(
            "proposal candidate_ref does not match shadow report",
        ));
    }
    if proposal.evaluation_ref != shadow_report.report_digest {
        return Err(DreamRsiError::ShadowReportMismatch(
            "proposal evaluation_ref does not match shadow report digest",
        ));
    }
    if !shadow_report.eligible_for_proposal {
        return Err(DreamRsiError::ShadowNotEligible(
            shadow_report.verdict_reason.clone(),
        ));
    }
    if evidence.get(proposal.evaluation_ref).is_none() {
        return Err(DreamRsiError::MissingEvidence {
            kind: "shadow-run evaluation",
            digest: proposal.evaluation_ref,
        });
    }
    if evidence.get(proposal.rollback_ref).is_none() {
        return Err(DreamRsiError::MissingEvidence {
            kind: "rollback plan",
            digest: proposal.rollback_ref,
        });
    }

    Ok(propose(proposal.clone()))
}
