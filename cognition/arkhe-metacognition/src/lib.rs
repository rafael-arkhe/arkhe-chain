#![forbid(unsafe_code)]

use arkhe_cognition_sdk::{worker::WorkerExecutionRecord, Digest32, EvidenceReader};

pub mod self_model;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfAssessment {
    pub confidence_bps: Option<u16>,
    pub evidence_coverage_bps: Option<u16>,
    pub brier_score_ppm: Option<u32>,
    pub expected_calibration_error_bps: Option<u16>,
    pub calibration_status: self_model::HistoryStatus,
    pub sample_count: u32,
    pub uncertainty: String,
}

/// Cohort history supplied by the host to empirically calibrate an assessment
/// against resolved predictions in `self_model`.
pub struct CalibrationContext<'a> {
    pub cohort: Digest32,
    pub minimum_samples: u32,
    pub samples: &'a [self_model::ResolvedPrediction],
    pub evidence: &'a EvidenceReader,
}

/// Evaluates an execution against an optional resolved cohort history.
///
/// - When `calibration` is `None`, returns uncalibrated `None` confidence and
///   coverage without inventing scores from raw references.
/// - When `calibration` is `Some`, delegates to `self_model::calibrate_history`:
///   - If `count >= minimum_samples` (`DescriptiveMetricsAvailable`), computes
///     empirical Brier and ECE metrics and bounded calibrated `confidence_bps`
///     on both `SelfAssessment` and `WorkerExecutionRecord`.
///   - If `count < minimum_samples` (`InsufficientHistory`), returns
///     `confidence_bps: None` with an explicit insufficient-history note.
pub fn assess_with_calibration(
    input_digest: Digest32,
    output_digest: Digest32,
    mut evidence_refs: Vec<Digest32>,
    calibration: Option<&CalibrationContext<'_>>,
) -> Result<(SelfAssessment, WorkerExecutionRecord), &'static str> {
    let assessment = match calibration {
        None => SelfAssessment {
            confidence_bps: None,
            evidence_coverage_bps: None,
            brier_score_ppm: None,
            expected_calibration_error_bps: None,
            calibration_status: self_model::HistoryStatus::InsufficientHistory,
            sample_count: 0,
            uncertainty:
                "uncalibrated: references alone establish neither correctness nor coverage".into(),
        },
        Some(ctx) => {
            let (report, calib_record) = self_model::calibrate_history(
                ctx.cohort,
                ctx.minimum_samples,
                ctx.samples,
                ctx.evidence,
            )?;
            if !evidence_refs.contains(&calib_record.output_digest) {
                evidence_refs.push(calib_record.output_digest);
            }
            let count = report.count();
            let brier = report.brier_score_ppm();
            let ece = report.expected_calibration_error_bps();
            match report.status() {
                self_model::HistoryStatus::DescriptiveMetricsAvailable => {
                    let brier_ppm = brier.unwrap_or(1_000_000);
                    let ece_bps = ece.unwrap_or(10_000);
                    let brier_skill_bps =
                        ((1_000_000u32.saturating_sub(brier_ppm)) / 100).min(10_000) as u16;
                    let ece_bound_bps = 10_000u16.saturating_sub(ece_bps);
                    let calibrated_confidence = brier_skill_bps.min(ece_bound_bps);
                    SelfAssessment {
                        confidence_bps: Some(calibrated_confidence),
                        evidence_coverage_bps: Some(10_000),
                        brier_score_ppm: Some(brier_ppm),
                        expected_calibration_error_bps: Some(ece_bps),
                        calibration_status: self_model::HistoryStatus::DescriptiveMetricsAvailable,
                        sample_count: count,
                        uncertainty: format!(
                            "calibrated_cohort: n={count} brier_ppm={brier_ppm} ece_bps={ece_bps}; descriptive cohort calibration only, no execution authority"
                        ),
                    }
                }
                self_model::HistoryStatus::InsufficientHistory => {
                    let coverage = if count == 0 {
                        None
                    } else {
                        Some(
                            ((u64::from(count) * 10_000) / u64::from(ctx.minimum_samples))
                                .min(10_000) as u16,
                        )
                    };
                    SelfAssessment {
                        confidence_bps: None,
                        evidence_coverage_bps: coverage,
                        brier_score_ppm: brier,
                        expected_calibration_error_bps: ece,
                        calibration_status: self_model::HistoryStatus::InsufficientHistory,
                        sample_count: count,
                        uncertainty: format!(
                            "insufficient_history: {count} of {} resolved cohort samples; calibrated confidence unavailable",
                            ctx.minimum_samples
                        ),
                    }
                }
            }
        }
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
    Ok((assessment, record))
}

pub fn assess(
    input_digest: Digest32,
    output_digest: Digest32,
    evidence_refs: Vec<Digest32>,
) -> (SelfAssessment, WorkerExecutionRecord) {
    assess_with_calibration(input_digest, output_digest, evidence_refs, None)
        .expect("uncalibrated assessment is infallible")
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
