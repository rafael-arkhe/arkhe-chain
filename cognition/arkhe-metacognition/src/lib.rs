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
    pub history_status: self_model::HistoryStatus,
    pub sample_count: u32,
    pub calibrated_lower_bps: Option<u16>,
    pub calibrated_upper_bps: Option<u16>,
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

/// Historical cohort context linking an assessment to host-authenticated Brier/ECE
/// records inside an immutable `EvidenceReader` snapshot with a raw confidence prior.
pub struct CohortAssessmentContext<'a> {
    pub cohort: Digest32,
    pub raw_confidence_bps: u16,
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
            history_status: self_model::HistoryStatus::InsufficientHistory,
            sample_count: 0,
            calibrated_lower_bps: None,
            calibrated_upper_bps: None,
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
                    let rmse_bps = (isqrt_u64(u64::from(brier_ppm)) * 10) as u16;
                    let half_width =
                        (u32::from(ece_bps) + u32::from(rmse_bps) / 2).min(5_000) as u16;
                    let lower = calibrated_confidence.saturating_sub(half_width);
                    let upper = calibrated_confidence.saturating_add(half_width).min(10_000);
                    SelfAssessment {
                        confidence_bps: Some(calibrated_confidence),
                        evidence_coverage_bps: Some(10_000),
                        brier_score_ppm: Some(brier_ppm),
                        expected_calibration_error_bps: Some(ece_bps),
                        calibration_status: self_model::HistoryStatus::DescriptiveMetricsAvailable,
                        history_status: self_model::HistoryStatus::DescriptiveMetricsAvailable,
                        sample_count: count,
                        calibrated_lower_bps: Some(lower),
                        calibrated_upper_bps: Some(upper),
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
                        history_status: self_model::HistoryStatus::InsufficientHistory,
                        sample_count: count,
                        calibrated_lower_bps: None,
                        calibrated_upper_bps: None,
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

/// Validates digests and runs uncalibrated assessment when no historical cohort is provided.
/// Rejects zero `input_digest` or `output_digest`.
pub fn try_assess(
    input_digest: Digest32,
    output_digest: Digest32,
    evidence_refs: Vec<Digest32>,
) -> Result<(SelfAssessment, WorkerExecutionRecord), &'static str> {
    if input_digest == Digest32::ZERO || output_digest == Digest32::ZERO {
        return Err("input_digest and output_digest must be non-zero");
    }
    if evidence_refs.contains(&Digest32::ZERO) {
        return Err("evidence_refs cannot contain zero digest");
    }
    assess_with_calibration(input_digest, output_digest, evidence_refs, None)
}

/// Connects assessment to historical Brier and ECE cohorts in `self_model.rs`.
///
/// - When the cohort has fewer than `minimum_samples`, returns `HistoryStatus::InsufficientHistory`
///   with `confidence_bps: None` and explicit insufficient-history diagnostics.
/// - When `HistoryStatus::DescriptiveMetricsAvailable`, computes a calibrated confidence estimate
///   and empirical `[calibrated_lower_bps, calibrated_upper_bps]` bounds from the matching
///   calibration bin and cohort-wide ECE/Brier scores.
pub fn assess_calibrated(
    input_digest: Digest32,
    output_digest: Digest32,
    mut evidence_refs: Vec<Digest32>,
    ctx: &CohortAssessmentContext<'_>,
) -> Result<(SelfAssessment, WorkerExecutionRecord), &'static str> {
    if input_digest == Digest32::ZERO || output_digest == Digest32::ZERO {
        return Err("input_digest and output_digest must be non-zero");
    }
    if ctx.raw_confidence_bps > 10_000 {
        return Err("raw_confidence_bps out of range");
    }
    if evidence_refs.contains(&Digest32::ZERO) {
        return Err("evidence_refs cannot contain zero digest");
    }

    let (report, cal_record) =
        self_model::calibrate_history(ctx.cohort, ctx.minimum_samples, ctx.samples, ctx.evidence)?;

    for ev in cal_record.evidence_refs {
        if !evidence_refs.contains(&ev) {
            evidence_refs.push(ev);
        }
    }

    let brier = report.brier_score_ppm();
    let ece = report.expected_calibration_error_bps();

    if report.status() == self_model::HistoryStatus::InsufficientHistory {
        let assessment = SelfAssessment {
            confidence_bps: None,
            evidence_coverage_bps: None,
            brier_score_ppm: brier,
            expected_calibration_error_bps: ece,
            calibration_status: self_model::HistoryStatus::InsufficientHistory,
            history_status: self_model::HistoryStatus::InsufficientHistory,
            sample_count: report.count(),
            calibrated_lower_bps: None,
            calibrated_upper_bps: None,
            uncertainty: format!(
                "insufficient history: {} of {} required resolved cohort samples",
                report.count(),
                ctx.minimum_samples
            ),
        };
        let record = WorkerExecutionRecord {
            classification: None,
            operation: None,
            module_id: "arkhe-metacognition".into(),
            module_version: env!("CARGO_PKG_VERSION").into(),
            input_digest,
            output_digest,
            evidence_refs,
            confidence_bps: None,
            uncertainty_note: Some(assessment.uncertainty.clone()),
            execution_id: format!("meta:{}", output_digest.to_hex()),
        };
        return Ok((assessment, record));
    }

    let bin_idx = usize::from(ctx.raw_confidence_bps / 1000).min(9);
    let bin = &report.bins()[bin_idx];
    let ece_bps = ece.unwrap_or(0);
    let brier_ppm = brier.unwrap_or(0);

    let empirical_rate = bin
        .observed_success_bps
        .or_else(|| report.observed_success_bps())
        .unwrap_or(ctx.raw_confidence_bps);
    let bin_weight = u64::from(bin.count).min(20);
    let raw = u64::from(ctx.raw_confidence_bps);
    let emp = u64::from(empirical_rate);
    let calibrated_bps = if bin_weight > 0 {
        ((raw * 4 + emp * bin_weight) / (4 + bin_weight)) as u16
    } else {
        ((raw * 3 + emp) / 4) as u16
    };

    let rmse_bps = (isqrt_u64(u64::from(brier_ppm)) * 10) as u16;
    let half_width = (u32::from(ece_bps) + u32::from(rmse_bps) / 2).min(5_000) as u16;
    let lower = calibrated_bps.saturating_sub(half_width);
    let upper = calibrated_bps.saturating_add(half_width).min(10_000);

    let coverage_bps =
        ((u64::from(report.count()) * 10_000) / u64::from(ctx.minimum_samples)).min(10_000) as u16;

    let assessment = SelfAssessment {
        confidence_bps: Some(calibrated_bps),
        evidence_coverage_bps: Some(coverage_bps),
        brier_score_ppm: brier,
        expected_calibration_error_bps: ece,
        calibration_status: self_model::HistoryStatus::DescriptiveMetricsAvailable,
        history_status: self_model::HistoryStatus::DescriptiveMetricsAvailable,
        sample_count: report.count(),
        calibrated_lower_bps: Some(lower),
        calibrated_upper_bps: Some(upper),
        uncertainty: format!(
            "cohort-calibrated (n={}, brier_ppm={}, ece_bps={}, bounds=[{}, {}]); descriptive only, not execution authority",
            report.count(),
            brier_ppm,
            ece_bps,
            lower,
            upper,
        ),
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

fn isqrt_u64(n: u64) -> u64 {
    if n < 2 {
        return n;
    }
    let mut x = n;
    let mut y = x.div_ceil(2);
    while y < x {
        x = y;
        y = (x + n / x) / 2;
    }
    x
}

pub fn assess(
    input_digest: Digest32,
    output_digest: Digest32,
    evidence_refs: Vec<Digest32>,
) -> (SelfAssessment, WorkerExecutionRecord) {
    match try_assess(input_digest, output_digest, evidence_refs) {
        Ok(res) => res,
        Err(reason) => {
            let assessment = SelfAssessment {
                confidence_bps: None,
                evidence_coverage_bps: None,
                brier_score_ppm: None,
                expected_calibration_error_bps: None,
                calibration_status: self_model::HistoryStatus::InsufficientHistory,
                history_status: self_model::HistoryStatus::InsufficientHistory,
                sample_count: 0,
                calibrated_lower_bps: None,
                calibrated_upper_bps: None,
                uncertainty: format!("rejected malformed assessment input: {reason}"),
            };
            let record = WorkerExecutionRecord {
                classification: None,
                operation: None,
                module_id: "arkhe-metacognition".into(),
                module_version: env!("CARGO_PKG_VERSION").into(),
                input_digest,
                output_digest,
                evidence_refs: vec![],
                confidence_bps: None,
                uncertainty_note: Some(assessment.uncertainty.clone()),
                execution_id: format!("meta:{}", output_digest.to_hex()),
            };
            (assessment, record)
        }
    }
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
