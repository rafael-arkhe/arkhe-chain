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

/// Avalia um candidato ancorado em `EvidenceReader` e computa confianca calibrada
/// por coorte usando `self_model::calibrate_history`. Rejeita candidatos nao ancorados
/// ou fora dos limites `[0, 10_000]` e falha fechado (`confidence_bps: None`) quando o
/// historico resolvido e insuficiente.
#[allow(clippy::too_many_arguments)]
pub fn assess_calibrated(
    input_digest: Digest32,
    output_digest: Digest32,
    candidate_ref: Digest32,
    raw_confidence_bps: u16,
    cohort: Digest32,
    minimum_samples: u32,
    history: &[self_model::ResolvedPrediction],
    evidence: &EvidenceReader,
) -> Result<
    (
        SelfAssessment,
        self_model::CalibrationReport,
        WorkerExecutionRecord,
    ),
    &'static str,
> {
    if candidate_ref == Digest32::ZERO || raw_confidence_bps > 10_000 {
        return Err("invalid candidate reference or confidence bounds");
    }
    if evidence.get(candidate_ref).is_none() {
        return Err("candidate evidence missing from snapshot");
    }

    let (report, cal_record) =
        self_model::calibrate_history(cohort, minimum_samples, history, evidence)?;

    let mut refs = Vec::with_capacity(1 + cal_record.evidence_refs.len());
    refs.push(candidate_ref);
    refs.extend(cal_record.evidence_refs);

    let coverage_bps =
        ((u64::from(report.count()) * 10_000) / u64::from(minimum_samples)).min(10_000) as u16;

    let (calibrated_bps, uncertainty) = match report.status() {
        self_model::HistoryStatus::InsufficientHistory => (
            None,
            format!(
                "insufficient cohort history ({}/{} samples); refusing uncalibrated confidence claim",
                report.count(),
                minimum_samples
            ),
        ),
        self_model::HistoryStatus::DescriptiveMetricsAvailable => {
            let bin_idx = usize::from(raw_confidence_bps / 1000).min(9);
            let empirical_bps = report
                .bins()
                .get(bin_idx)
                .and_then(|b| b.observed_success_bps)
                .or_else(|| report.observed_success_bps())
                .unwrap_or(0);
            let ece_bps = report.expected_calibration_error_bps().unwrap_or(10_000);
            // Conservative shrinkage: cap by empirical success and subtract half the cohort ECE.
            let conservative = raw_confidence_bps
                .min(empirical_bps)
                .saturating_sub(ece_bps / 2);
            let uncertainty_bps = 10_000u16.saturating_sub(conservative);
            (
                Some(conservative),
                format!(
                    "cohort-calibrated confidence={conservative}bps (raw={raw_confidence_bps}bps, empirical={empirical_bps}bps, ece={ece_bps}bps, uncertainty={uncertainty_bps}bps)"
                ),
            )
        }
    };

    let assessment = SelfAssessment {
        confidence_bps: calibrated_bps,
        evidence_coverage_bps: Some(coverage_bps),
        brier_score_ppm: report.brier_score_ppm(),
        expected_calibration_error_bps: report.expected_calibration_error_bps(),
        calibration_status: report.status(),
        sample_count: report.count(),
        uncertainty: uncertainty.clone(),
    };
    let record = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-metacognition".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest,
        output_digest,
        evidence_refs: refs,
        confidence_bps: calibrated_bps,
        uncertainty_note: Some(uncertainty),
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

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_cognition_sdk::EvidenceEnvelope;

    fn make_cohort_history(
        cohort: Digest32,
        entries: &[(u8, u16, bool)],
    ) -> (Vec<self_model::ResolvedPrediction>, EvidenceReader) {
        let mut envs = Vec::new();
        let mut resolved = Vec::new();
        for &(id, pred_bps, observed) in entries {
            let pred_at = i64::from(id) * 10 + 1;
            let res_at = pred_at + 5;
            let pred_digest =
                self_model::prediction_payload_digest(cohort, pred_bps, pred_at).unwrap();
            let pred_rec_bytes = format!("pred-rec-{id}").into_bytes();
            let pred_ref = Digest32::blake3(b"AKG:TEST:PRED:REC:v1\0", &pred_rec_bytes);

            let out_rec_bytes = format!("out-rec-{id}").into_bytes();
            let out_ref = Digest32::blake3(b"AKG:TEST:OUT:REC:v1\0", &out_rec_bytes);
            let out_digest =
                self_model::outcome_payload_digest(pred_ref, observed, res_at).unwrap();

            envs.push(EvidenceEnvelope {
                record_hash: pred_ref,
                kind: self_model::PREDICTION_KIND.into(),
                subject: cohort,
                payload_digest: pred_digest,
                policy_digest: None,
                causal_parents: vec![],
            });
            envs.push(EvidenceEnvelope {
                record_hash: out_ref,
                kind: self_model::OUTCOME_KIND.into(),
                subject: pred_ref,
                payload_digest: out_digest,
                policy_digest: None,
                causal_parents: vec![pred_ref],
            });
            resolved.push(self_model::ResolvedPrediction {
                prediction_ref: pred_ref,
                outcome_ref: out_ref,
                predicted_bps: pred_bps,
                observed,
                predicted_at: pred_at,
                resolved_at: res_at,
            });
        }
        let cand_ref = Digest32::blake3(b"AKG:TEST:CAND:v1\0", b"candidate");
        envs.push(EvidenceEnvelope {
            record_hash: cand_ref,
            kind: "arkhe/model-plan-candidate/v1".into(),
            subject: cohort,
            payload_digest: Digest32::blake3(b"AKG:TEST:CAND:PAYLOAD:v1\0", b"payload"),
            policy_digest: None,
            causal_parents: vec![],
        });
        (resolved, EvidenceReader::from_snapshot(envs).unwrap())
    }

    #[test]
    fn assess_calibrated_computes_conservative_cohort_confidence() {
        let cohort = Digest32::blake3(b"AKG:COHORT:v1\0", b"ops-v1");
        let cand_ref = Digest32::blake3(b"AKG:TEST:CAND:v1\0", b"candidate");
        let (history, reader) = make_cohort_history(
            cohort,
            &[
                (1, 8000, true),
                (2, 8000, true),
                (3, 8000, true),
                (4, 8000, false),
            ],
        );
        let (assessment, report, wer) = assess_calibrated(
            Digest32::blake3(b"in", b"1"),
            Digest32::blake3(b"out", b"1"),
            cand_ref,
            8500,
            cohort,
            4,
            &history,
            &reader,
        )
        .unwrap();
        assert_eq!(
            report.status(),
            self_model::HistoryStatus::DescriptiveMetricsAvailable
        );
        // Empirical success in 8000 bin is 7500bps, ECE is 500bps -> conservative = 7500 - 250 = 7250bps
        assert_eq!(assessment.confidence_bps, Some(7250));
        assert_eq!(assessment.evidence_coverage_bps, Some(10_000));
        assert_eq!(wer.confidence_bps, Some(7250));
    }

    #[test]
    fn assess_calibrated_fails_closed_when_ungrounded_or_insufficient_history() {
        let cohort = Digest32::blake3(b"AKG:COHORT:v1\0", b"ops-v1");
        let cand_ref = Digest32::blake3(b"AKG:TEST:CAND:v1\0", b"candidate");
        let (history, reader) = make_cohort_history(cohort, &[(1, 8000, true)]);

        let (assessment, report, wer) = assess_calibrated(
            Digest32::blake3(b"in", b"2"),
            Digest32::blake3(b"out", b"2"),
            cand_ref,
            8500,
            cohort,
            4,
            &history,
            &reader,
        )
        .unwrap();
        assert_eq!(
            report.status(),
            self_model::HistoryStatus::InsufficientHistory
        );
        assert_eq!(assessment.confidence_bps, None);
        assert_eq!(wer.confidence_bps, None);

        let missing = Digest32::blake3(b"missing", b"cand");
        assert_eq!(
            assess_calibrated(
                Digest32::blake3(b"in", b"2"),
                Digest32::blake3(b"out", b"2"),
                missing,
                8500,
                cohort,
                1,
                &history,
                &reader,
            )
            .unwrap_err(),
            "candidate evidence missing from snapshot"
        );
    }
}
