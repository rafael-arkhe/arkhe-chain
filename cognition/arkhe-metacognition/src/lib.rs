use arkhe_cognition_sdk::{
    worker::WorkerExecutionRecord, CanonicalEncode, Digest32, EvidenceReader,
};

pub mod self_model;

use self_model::{CalibrationReport, HistoryStatus, CALIBRATION_REPORT_KIND};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfAssessment {
    pub confidence_bps: Option<u16>,
    pub evidence_coverage_bps: Option<u16>,
    pub uncertainty: String,
}

/// Optional host-supplied calibration snapshot and immutable evidence reader
/// for constant-time empirical assessment.
pub struct CalibrationContext<'a> {
    pub report: Option<&'a CalibrationReport>,
    pub predicted_bps: u16,
    pub evidence: &'a EvidenceReader,
}

pub fn assess(
    input_digest: Digest32,
    output_digest: Digest32,
    evidence_refs: Vec<Digest32>,
) -> (SelfAssessment, WorkerExecutionRecord) {
    assess_with_calibration(input_digest, output_digest, evidence_refs, None)
}

/// Unified metacognitive assessment that verifies an optional persisted
/// `CalibrationReport` against an immutable `EvidenceReader` snapshot in
/// constant time, deriving empirical `confidence_bps` and
/// `evidence_coverage_bps` or failing closed to `None`.
pub fn assess_with_calibration(
    input_digest: Digest32,
    output_digest: Digest32,
    evidence_refs: Vec<Digest32>,
    context: Option<CalibrationContext<'_>>,
) -> (SelfAssessment, WorkerExecutionRecord) {
    let mut record_refs = evidence_refs.clone();
    let (confidence_bps, evidence_coverage_bps, uncertainty) = match context {
        None => (
            None,
            None,
            "uncalibrated: references alone establish neither correctness nor coverage".into(),
        ),
        Some(ctx) => {
            let coverage = if evidence_refs.is_empty() {
                None
            } else {
                let verified = evidence_refs
                    .iter()
                    .filter(|digest| **digest != Digest32::ZERO && ctx.evidence.get(**digest).is_some())
                    .count() as u64;
                Some(((verified * 10_000) / (evidence_refs.len() as u64)) as u16)
            };

            let (confidence, note) = if ctx.predicted_bps > 10_000 {
                (
                    None,
                    "uncalibrated: candidate predicted_bps exceeds 10000".into(),
                )
            } else if let Some(report) = ctx.report {
                let expected_digest = report.object_digest();
                let verified_envelope = report.cohort() != Digest32::ZERO
                    && report.history_digest() != Digest32::ZERO
                    && ctx.evidence.get(expected_digest).is_some_and(|env| {
                        env.kind == CALIBRATION_REPORT_KIND
                            && env.record_hash == expected_digest
                            && env.payload_digest == expected_digest
                            && env.subject == report.cohort()
                    });

                if !verified_envelope {
                    (
                        None,
                        "uncalibrated: calibration report digest verification failed against evidence snapshot".into(),
                    )
                } else {
                    if !record_refs.contains(&expected_digest) {
                        record_refs.push(expected_digest);
                    }
                    let history_hex = report.history_digest().to_hex();
                    let sample_count = report.count();
                    match report.status() {
                        HistoryStatus::InsufficientHistory => (
                            None,
                            format!(
                                "uncalibrated: insufficient history (history_digest={history_hex}, samples={sample_count}, minimum_samples={})",
                                report.minimum_samples()
                            ),
                        ),
                        HistoryStatus::DescriptiveMetricsAvailable => {
                            let bin_idx = usize::from(ctx.predicted_bps / 1000).min(9);
                            match report.bins().get(bin_idx).filter(|bin| {
                                bin.lower_bps <= ctx.predicted_bps
                                    && ctx.predicted_bps <= bin.upper_bps_inclusive
                            }) {
                                Some(bin) => match bin.observed_success_bps {
                                    Some(observed_bps) => (
                                        Some(observed_bps),
                                        format!(
                                            "empirical bin calibration from persisted snapshot (history_digest={history_hex}, samples={sample_count}, bin={}..={}bps, bin_samples={})",
                                            bin.lower_bps, bin.upper_bps_inclusive, bin.count
                                        ),
                                    ),
                                    None => (
                                        None,
                                        format!(
                                            "uncalibrated: matching prediction bin has no resolved samples (history_digest={history_hex}, samples={sample_count})"
                                        ),
                                    ),
                                },
                                None => (
                                    None,
                                    format!(
                                        "uncalibrated: calibration report missing matching bin (history_digest={history_hex}, samples={sample_count})"
                                    ),
                                ),
                            }
                        }
                    }
                }
            } else {
                (
                    None,
                    "uncalibrated: no persisted calibration snapshot available".into(),
                )
            };

            (confidence, coverage, note)
        }
    };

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
        evidence_refs: record_refs,
        confidence_bps: assessment.confidence_bps,
        uncertainty_note: Some(assessment.uncertainty.clone()),
        execution_id: format!("meta:{}", output_digest.to_hex()),
    };
    (assessment, record)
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
