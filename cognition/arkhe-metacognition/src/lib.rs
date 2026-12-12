#![forbid(unsafe_code)]

use arkhe_cognition_sdk::{
    worker::WorkerExecutionRecord, CanonicalEncode, Digest32, EvidenceReader,
};
use serde::Serialize;
use std::collections::HashSet;

pub mod self_model;

use self_model::{CalibrationReport, HistoryStatus, CALIBRATION_REPORT_KIND};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SelfAssessment {
    pub confidence_bps: Option<u16>,
    pub evidence_coverage_bps: Option<u16>,
    pub brier_score_ppm: Option<u32>,
    pub expected_calibration_error_bps: Option<u16>,
    pub calibration_status: self_model::HistoryStatus,
    pub sample_count: u32,
    pub uncertainty: String,
}

/// Optional host-supplied persisted calibration snapshot and immutable evidence
/// reader for constant-time empirical assessment.
pub struct CalibrationSnapshotContext<'a> {
    pub report: Option<&'a CalibrationReport>,
    pub predicted_bps: u16,
    pub evidence: &'a EvidenceReader,
}

/// Unified metacognitive assessment that verifies an optional persisted
/// `CalibrationReport` against an immutable `EvidenceReader` snapshot in
/// constant time, deriving empirical `confidence_bps` and
/// `evidence_coverage_bps` or failing closed to `None`.
pub fn assess_with_snapshot(
    input_digest: Digest32,
    output_digest: Digest32,
    evidence_refs: Vec<Digest32>,
    context: Option<CalibrationSnapshotContext<'_>>,
) -> (SelfAssessment, WorkerExecutionRecord) {
    let mut record_refs = evidence_refs.clone();
    let assessment = match context {
        None => SelfAssessment {
            confidence_bps: None,
            evidence_coverage_bps: None,
            brier_score_ppm: None,
            expected_calibration_error_bps: None,
            calibration_status: HistoryStatus::InsufficientHistory,
            sample_count: 0,
            uncertainty:
                "uncalibrated: references alone establish neither correctness nor coverage".into(),
        },
        Some(ctx) => {
            let coverage = if evidence_refs.is_empty() {
                None
            } else {
                let verified = evidence_refs
                    .iter()
                    .filter(|digest| {
                        **digest != Digest32::ZERO && ctx.evidence.get(**digest).is_some()
                    })
                    .count() as u64;
                Some(((verified * 10_000) / (evidence_refs.len() as u64)) as u16)
            };

            if ctx.predicted_bps > 10_000 {
                SelfAssessment {
                    confidence_bps: None,
                    evidence_coverage_bps: coverage,
                    brier_score_ppm: None,
                    expected_calibration_error_bps: None,
                    calibration_status: HistoryStatus::InsufficientHistory,
                    sample_count: 0,
                    uncertainty: "uncalibrated: candidate predicted_bps exceeds 10000".into(),
                }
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
                    SelfAssessment {
                        confidence_bps: None,
                        evidence_coverage_bps: coverage,
                        brier_score_ppm: None,
                        expected_calibration_error_bps: None,
                        calibration_status: HistoryStatus::InsufficientHistory,
                        sample_count: 0,
                        uncertainty: "uncalibrated: calibration report digest verification failed against evidence snapshot".into(),
                    }
                } else {
                    if !record_refs.contains(&expected_digest) {
                        record_refs.push(expected_digest);
                    }
                    let history_hex = report.history_digest().to_hex();
                    let sample_count = report.count();
                    let brier_score_ppm = report.brier_score_ppm();
                    let expected_calibration_error_bps = report.expected_calibration_error_bps();
                    let calibration_status = report.status();
                    let (confidence_bps, uncertainty) = match calibration_status {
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
                    };
                    SelfAssessment {
                        confidence_bps,
                        evidence_coverage_bps: coverage,
                        brier_score_ppm,
                        expected_calibration_error_bps,
                        calibration_status,
                        sample_count,
                        uncertainty,
                    }
                }
            } else {
                SelfAssessment {
                    confidence_bps: None,
                    evidence_coverage_bps: coverage,
                    brier_score_ppm: None,
                    expected_calibration_error_bps: None,
                    calibration_status: HistoryStatus::InsufficientHistory,
                    sample_count: 0,
                    uncertainty: "uncalibrated: no persisted calibration snapshot available".into(),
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
        evidence_refs: record_refs,
        confidence_bps: assessment.confidence_bps,
        uncertainty_note: Some(assessment.uncertainty.clone()),
        execution_id: format!("meta:{}", output_digest.to_hex()),
    };
    (assessment, record)
}

/// Cohort history supplied by the host to empirically calibrate an assessment
/// against resolved predictions in `self_model`.
pub struct CalibrationContext<'a> {
    pub cohort: Digest32,
    pub minimum_samples: u32,
    pub samples: &'a [self_model::ResolvedPrediction],
    pub evidence: &'a EvidenceReader,
}

/// Snapshot-backed calibration context for constant-time unified assessments.
pub struct CalibrationSnapshotContext<'a> {
    pub report: Option<&'a self_model::CalibrationReport>,
    pub predicted_bps: u16,
    pub evidence: &'a EvidenceReader,
}

/// Constant-time unified assessment using a pre-materialized `CalibrationReport` snapshot.
pub fn assess_with_snapshot(
    input_digest: Digest32,
    output_digest: Digest32,
    mut evidence_refs: Vec<Digest32>,
    calibration: Option<CalibrationSnapshotContext<'_>>,
) -> (SelfAssessment, WorkerExecutionRecord) {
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
            let _ = ctx.evidence;
            match ctx.report {
                None => SelfAssessment {
                    confidence_bps: None,
                    evidence_coverage_bps: None,
                    brier_score_ppm: None,
                    expected_calibration_error_bps: None,
                    calibration_status: self_model::HistoryStatus::InsufficientHistory,
                    sample_count: 0,
                    uncertainty: format!(
                        "uncalibrated_snapshot: predicted_bps={}; no cohort snapshot available",
                        ctx.predicted_bps
                    ),
                },
                Some(report) => {
                    let report_digest = report.object_digest();
                    if !evidence_refs.contains(&report_digest) {
                        evidence_refs.push(report_digest);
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
                            let calibrated_confidence =
                                brier_skill_bps.min(ece_bound_bps).min(ctx.predicted_bps);
                            SelfAssessment {
                                confidence_bps: Some(calibrated_confidence),
                                evidence_coverage_bps: Some(10_000),
                                brier_score_ppm: Some(brier_ppm),
                                expected_calibration_error_bps: Some(ece_bps),
                                calibration_status:
                                    self_model::HistoryStatus::DescriptiveMetricsAvailable,
                                sample_count: count,
                                uncertainty: format!(
                                    "calibrated_snapshot: n={count} brier_ppm={brier_ppm} ece_bps={ece_bps}; descriptive cohort calibration only, no execution authority"
                                ),
                            }
                        }
                        self_model::HistoryStatus::InsufficientHistory => SelfAssessment {
                            confidence_bps: None,
                            evidence_coverage_bps: None,
                            brier_score_ppm: brier,
                            expected_calibration_error_bps: ece,
                            calibration_status: self_model::HistoryStatus::InsufficientHistory,
                            sample_count: count,
                            uncertainty: format!(
                                "insufficient_history_snapshot: n={count}; descriptive metrics unavailable"
                            ),
                        },
                    }
                }
            }
        }
    };
    let mut b = input_digest.0.to_vec();
    b.extend_from_slice(&output_digest.0);
    let mut seen = HashSet::new();
    for r in &evidence_refs {
        if seen.insert(*r) {
            b.extend_from_slice(&r.0);
        }
    }
    let out = Digest32::blake3(b"AKG:METACOG:SNAPSHOT:v1\0", &b);
    let record = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-metacognition".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest,
        output_digest: out,
        evidence_refs,
        confidence_bps: assessment.confidence_bps,
        uncertainty_note: Some(assessment.uncertainty.clone()),
        execution_id: format!("metacog:{}", out.to_hex()),
    };
    (assessment, record)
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

/// Pre-materialized calibration snapshot context for constant-time hot-path
/// assessments without replaying raw cohort history.
pub struct CalibrationSnapshotContext<'a> {
    pub report: Option<&'a self_model::CalibrationReport>,
    pub predicted_bps: u16,
    pub evidence: &'a EvidenceReader,
}

/// Constant-time unified metacognitive assessment against an admitted
/// `CalibrationReport` snapshot. Fails closed to `confidence_bps: None` on
/// missing, insufficient, empty-bin, or tampered reports.
pub fn assess_with_snapshot(
    input_digest: Digest32,
    output_digest: Digest32,
    mut evidence_refs: Vec<Digest32>,
    snapshot: Option<CalibrationSnapshotContext<'_>>,
) -> (SelfAssessment, WorkerExecutionRecord) {
    let evidence_coverage_bps = match &snapshot {
        Some(ctx) if !evidence_refs.is_empty() => {
            let present = evidence_refs
                .iter()
                .filter(|digest| ctx.evidence.get(**digest).is_some())
                .count();
            Some(((present as u64) * 10_000 / (evidence_refs.len() as u64)) as u16)
        }
        _ => None,
    };

    let assessment = match snapshot {
        None => SelfAssessment {
            confidence_bps: None,
            evidence_coverage_bps,
            brier_score_ppm: None,
            expected_calibration_error_bps: None,
            calibration_status: self_model::HistoryStatus::InsufficientHistory,
            sample_count: 0,
            uncertainty:
                "uncalibrated: references alone establish neither correctness nor coverage".into(),
        },
        Some(ctx) => match ctx.report {
            None => SelfAssessment {
                confidence_bps: None,
                evidence_coverage_bps,
                brier_score_ppm: None,
                expected_calibration_error_bps: None,
                calibration_status: self_model::HistoryStatus::InsufficientHistory,
                sample_count: 0,
                uncertainty: "uncalibrated: no admitted calibration snapshot available".into(),
            },
            Some(report) => {
                let report_digest = report.object_digest();
                let verified = ctx.predicted_bps <= 10_000
                    && matches!(
                        ctx.evidence.get(report_digest),
                        Some(env)
                            if env.record_hash == report_digest
                                && env.payload_digest == report_digest
                                && env.kind == self_model::CALIBRATION_REPORT_KIND
                    );
                if !verified {
                    SelfAssessment {
                        confidence_bps: None,
                        evidence_coverage_bps,
                        brier_score_ppm: None,
                        expected_calibration_error_bps: None,
                        calibration_status: self_model::HistoryStatus::InsufficientHistory,
                        sample_count: 0,
                        uncertainty: format!(
                            "calibration snapshot verification failed for report={}",
                            report_digest.to_hex()
                        ),
                    }
                } else {
                    if !evidence_refs.contains(&report_digest) {
                        evidence_refs.push(report_digest);
                    }
                    let bin_index = usize::from(ctx.predicted_bps / 1000).min(9);
                    let confidence_bps = if report.status()
                        == self_model::HistoryStatus::DescriptiveMetricsAvailable
                    {
                        let bin = &report.bins()[bin_index];
                        if bin.count > 0 {
                            bin.observed_success_bps
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    let uncertainty = match (report.status(), confidence_bps) {
                        (self_model::HistoryStatus::InsufficientHistory, _) => format!(
                            "insufficient calibration history (samples={}, history={})",
                            report.count(),
                            report.history_digest().to_hex()
                        ),
                        (self_model::HistoryStatus::DescriptiveMetricsAvailable, None) => format!(
                            "empty calibration bin {} for predicted_bps={} (samples={}, history={})",
                            bin_index,
                            ctx.predicted_bps,
                            report.count(),
                            report.history_digest().to_hex()
                        ),
                        (self_model::HistoryStatus::DescriptiveMetricsAvailable, Some(_)) => {
                            format!(
                                "calibrated snapshot (samples={}, bin={}, history={}); descriptive only",
                                report.count(),
                                bin_index,
                                report.history_digest().to_hex()
                            )
                        }
                    };
                    SelfAssessment {
                        confidence_bps,
                        evidence_coverage_bps,
                        brier_score_ppm: report.brier_score_ppm(),
                        expected_calibration_error_bps: report.expected_calibration_error_bps(),
                        calibration_status: report.status(),
                        sample_count: report.count(),
                        uncertainty,
                    }
                }
            }
        },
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
/// immutable `EvidenceReader` snapshot for a specific candidate `predicted_bps`.
///
/// Populates `confidence_bps` only when `CalibrationReport::status()` is
/// `HistoryStatus::DescriptiveMetricsAvailable` and the candidate bin has at
/// least one resolved sample. Never converts `None` to `0` and never grants
/// execution authority outside `ContainmentGate`.
#[allow(clippy::too_many_arguments)]
pub fn assess_cohort_with_calibration(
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
        brier_score_ppm: report.brier_score_ppm(),
        expected_calibration_error_bps: report.expected_calibration_error_bps(),
        calibration_status: report.status(),
        sample_count: report.count(),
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

/// Pre-materialized calibration snapshot context for constant-time hot-path assessments.
pub struct CalibrationSnapshotContext<'a> {
    pub report: Option<&'a self_model::CalibrationReport>,
    pub predicted_bps: u16,
    pub evidence: &'a EvidenceReader,
}

/// Constant-time unified metacognition assessment against a pre-materialized
/// `CalibrationReport` snapshot. Never grants execution authority outside `ContainmentGate`.
pub fn assess_with_snapshot(
    input_digest: Digest32,
    output_digest: Digest32,
    mut evidence_refs: Vec<Digest32>,
    ctx: Option<CalibrationSnapshotContext<'_>>,
) -> (SelfAssessment, WorkerExecutionRecord) {
    let assessment = match ctx {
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
            let evidence_coverage_bps = if evidence_refs.is_empty() {
                None
            } else {
                let present = evidence_refs
                    .iter()
                    .filter(|digest| ctx.evidence.get(**digest).is_some())
                    .count();
                Some(((present as u64) * 10_000 / (evidence_refs.len() as u64)) as u16)
            };
            match ctx.report {
                None => SelfAssessment {
                    confidence_bps: None,
                    evidence_coverage_bps,
                    brier_score_ppm: None,
                    expected_calibration_error_bps: None,
                    calibration_status: self_model::HistoryStatus::InsufficientHistory,
                    sample_count: 0,
                    uncertainty: "no materialized calibration snapshot available".into(),
                },
                Some(report) => {
                    let report_digest = report.object_digest();
                    if !evidence_refs.contains(&report_digest) {
                        evidence_refs.push(report_digest);
                    }
                    let bin_index = usize::from(ctx.predicted_bps.min(10_000) / 1000).min(9);
                    let confidence_bps = if report.status()
                        == self_model::HistoryStatus::DescriptiveMetricsAvailable
                    {
                        let bin = &report.bins()[bin_index];
                        if bin.count > 0 {
                            bin.observed_success_bps
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    let uncertainty = match (report.status(), confidence_bps) {
                        (self_model::HistoryStatus::InsufficientHistory, _) => format!(
                            "insufficient cohort history (count={}); calibration_report={}",
                            report.count(),
                            report_digest.to_hex()
                        ),
                        (self_model::HistoryStatus::DescriptiveMetricsAvailable, None) => format!(
                            "calibrated cohort has empty bin {} for predicted_bps={}; calibration_report={}",
                            bin_index,
                            ctx.predicted_bps,
                            report_digest.to_hex()
                        ),
                        (self_model::HistoryStatus::DescriptiveMetricsAvailable, Some(_)) => {
                            format!(
                                "descriptive cohort calibration (count={}, bin={}); calibration_report={}",
                                report.count(),
                                bin_index,
                                report_digest.to_hex()
                            )
                        }
                    };
                    SelfAssessment {
                        confidence_bps,
                        evidence_coverage_bps,
                        brier_score_ppm: report.brier_score_ppm(),
                        expected_calibration_error_bps: report.expected_calibration_error_bps(),
                        calibration_status: report.status(),
                        sample_count: report.count(),
                        uncertainty,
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
