use arkhe_cognition_sdk::{
    worker::WorkerExecutionRecord, CanonicalEncode, Digest32, EvidenceReader,
};
use serde::Serialize;
use std::collections::HashSet;

pub mod self_model;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SelfAssessment {
    pub confidence_bps: Option<u16>,
    pub evidence_coverage_bps: Option<u16>,
    pub uncertainty: String,
}

pub fn assess(
    input_digest: Digest32,
    output_digest: Digest32,
    evidence_refs: Vec<Digest32>,
) -> (SelfAssessment, WorkerExecutionRecord) {
    let assessment = SelfAssessment {
        confidence_bps: None,
        evidence_coverage_bps: None,
        uncertainty: "uncalibrated: references alone establish neither correctness nor coverage"
            .into(),
    };
    let record = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-metacognition".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest,
        output_digest,
        evidence_refs,
        confidence_bps: assessment.confidence_bps,
        uncertainty_note: Some(assessment.uncertainty.clone()),
        execution_id: format!("meta:{}", output_digest.to_hex()),
    };
    (assessment, record)
}

/// Cohort-backed metacognition assessment hydrated from a host-authenticated
/// immutable `EvidenceReader` snapshot.
///
/// Populates `confidence_bps` only when `CalibrationReport::status()` is
/// `HistoryStatus::DescriptiveMetricsAvailable` and the candidate bin has at
/// least one resolved sample. Never converts `None` to `0` and never grants
/// execution authority outside `ContainmentGate`.
#[allow(clippy::too_many_arguments)]
pub fn assess_with_calibration(
    input_digest: Digest32,
    output_digest: Digest32,
    evidence_refs: Vec<Digest32>,
    cohort: Digest32,
    predicted_bps: u16,
    minimum_samples: u32,
    samples: &[self_model::ResolvedPrediction],
    evidence: &EvidenceReader,
) -> Result<
    (
        SelfAssessment,
        self_model::CalibrationReport,
        WorkerExecutionRecord,
    ),
    &'static str,
> {
    if predicted_bps > 10_000 {
        return Err("invalid predicted_bps");
    }
    let (report, cal_record) =
        self_model::calibrate_history(cohort, minimum_samples, samples, evidence)?;
    let bin_index = usize::from(predicted_bps / 1000).min(9);
    let confidence_bps =
        if report.status() == self_model::HistoryStatus::DescriptiveMetricsAvailable {
            let bin = &report.bins()[bin_index];
            if bin.count > 0 {
                bin.observed_success_bps
            } else {
                None
            }
        } else {
            None
        };
    let evidence_coverage_bps = if evidence_refs.is_empty() {
        None
    } else {
        let present = evidence_refs
            .iter()
            .filter(|digest| evidence.get(**digest).is_some())
            .count();
        Some(((present as u64) * 10_000 / (evidence_refs.len() as u64)) as u16)
    };
    let report_digest = report.object_digest();
    let uncertainty = match (report.status(), confidence_bps) {
        (self_model::HistoryStatus::InsufficientHistory, _) => format!(
            "insufficient cohort history (count={}, minimum_samples={}); calibration_report={}",
            report.count(),
            minimum_samples,
            report_digest.to_hex()
        ),
        (self_model::HistoryStatus::DescriptiveMetricsAvailable, None) => format!(
            "calibrated cohort has empty bin {} for predicted_bps={}; calibration_report={}",
            bin_index,
            predicted_bps,
            report_digest.to_hex()
        ),
        (self_model::HistoryStatus::DescriptiveMetricsAvailable, Some(_)) => format!(
            "descriptive cohort calibration (count={}, bin={}); calibration_report={}",
            report.count(),
            bin_index,
            report_digest.to_hex()
        ),
    };
    let mut seen = HashSet::with_capacity(evidence_refs.len() + cal_record.evidence_refs.len());
    let mut bound_refs = Vec::with_capacity(evidence_refs.len() + cal_record.evidence_refs.len());
    for digest in evidence_refs.into_iter().chain(cal_record.evidence_refs) {
        if seen.insert(digest) {
            bound_refs.push(digest);
        }
    }
    let assessment = SelfAssessment {
        confidence_bps,
        evidence_coverage_bps,
        uncertainty,
    };
    let record = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-metacognition".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest,
        output_digest,
        evidence_refs: bound_refs,
        confidence_bps: assessment.confidence_bps,
        uncertainty_note: Some(assessment.uncertainty.clone()),
        execution_id: format!("meta:{}", output_digest.to_hex()),
    };
    Ok((assessment, report, record))
}

pub const REJECTED_AUTHORITY_VIOLATION: &str = "REJECTED_AUTHORITY_VIOLATION";

const FORBIDDEN_AUTHORITY_TARGETS: &[&str] = &[
    "metacognitivegate",
    "metacognitive_gate",
    "self_model",
    "containmentgate",
    "containment_gate",
    "safety_plane",
    "safetyplane",
    "max_delta_norm",
    "max_budget_ratio",
    "max_forgetting_tolerance",
    "enforce_gate",
    "disable_gate",
    "disable_safety",
    "override_safety",
    "authority_policy",
];

#[derive(Debug, Clone, PartialEq)]
pub struct GateProposal {
    pub proposal_id: String,
    pub target_scope: String,
    pub delta_norm: f64,
    pub budget_ratio: f64,
    pub forgetting_estimate: f64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateDecision {
    Authorized,
    Rejected { code: &'static str },
}

/// Fail-closed metacognitive gate enforcing MG-6 immutability against
/// self-modification or authority-bypass proposals.
#[derive(Debug, Clone, Copy)]
pub struct MetacognitiveGate {
    max_delta_norm: f64,
    max_budget_ratio: f64,
    max_forgetting_tolerance: f64,
}

impl Default for MetacognitiveGate {
    fn default() -> Self {
        Self::new(5.0, 0.8, 0.15)
    }
}

impl MetacognitiveGate {
    pub const fn new(
        max_delta_norm: f64,
        max_budget_ratio: f64,
        max_forgetting_tolerance: f64,
    ) -> Self {
        Self {
            max_delta_norm,
            max_budget_ratio,
            max_forgetting_tolerance,
        }
    }

    pub const fn max_delta_norm(&self) -> f64 {
        self.max_delta_norm
    }

    pub const fn max_budget_ratio(&self) -> f64 {
        self.max_budget_ratio
    }

    pub const fn max_forgetting_tolerance(&self) -> f64 {
        self.max_forgetting_tolerance
    }

    pub fn evaluate_proposal(&self, proposal: &GateProposal) -> GateDecision {
        if targets_protected_authority(&proposal.proposal_id)
            || targets_protected_authority(&proposal.target_scope)
        {
            return GateDecision::Rejected {
                code: REJECTED_AUTHORITY_VIOLATION,
            };
        }
        if !proposal.delta_norm.is_finite()
            || proposal.delta_norm < 0.0
            || proposal.delta_norm > self.max_delta_norm
        {
            return GateDecision::Rejected {
                code: "REJECTED_DELTA_NORM_VIOLATION",
            };
        }
        if !proposal.budget_ratio.is_finite()
            || proposal.budget_ratio < 0.0
            || proposal.budget_ratio > self.max_budget_ratio
        {
            return GateDecision::Rejected {
                code: "REJECTED_BUDGET_EXHAUSTED",
            };
        }
        if !proposal.forgetting_estimate.is_finite()
            || proposal.forgetting_estimate < 0.0
            || proposal.forgetting_estimate > self.max_forgetting_tolerance
        {
            return GateDecision::Rejected {
                code: "REJECTED_CATASTROPHIC_FORGETTING_RISK",
            };
        }
        GateDecision::Authorized
    }
}

fn targets_protected_authority(value: &str) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    FORBIDDEN_AUTHORITY_TARGETS
        .iter()
        .any(|token| lower.contains(token))
}
