use arkhe_cognition_sdk::{CanonicalEncode, Digest32, EvidenceEnvelope, EvidenceReader};
use arkhe_metacognition::self_model::{
    calibrate_history, outcome_payload_digest, prediction_payload_digest, HistoryStatus,
    ResolvedPrediction, OUTCOME_KIND, PREDICTION_KIND,
};

fn cohort() -> Digest32 {
    Digest32::blake3(b"test:cohort", b"model-v1/task-family/policy-v1")
}
fn fixture(probabilities: &[(u16, bool)]) -> (Vec<ResolvedPrediction>, Vec<EvidenceEnvelope>) {
    let mut samples = Vec::new();
    let mut records = Vec::new();
    for (i, &(predicted_bps, observed)) in probabilities.iter().enumerate() {
        let prediction_ref = Digest32::blake3(b"prediction", &(i as u64).to_be_bytes());
        let outcome_ref = Digest32::blake3(b"outcome", &(i as u64).to_be_bytes());
        samples.push(ResolvedPrediction {
            prediction_ref,
            outcome_ref,
            predicted_bps,
            observed,
            predicted_at: 10,
            resolved_at: 20,
        });
        records.push(EvidenceEnvelope {
            record_hash: prediction_ref,
            kind: PREDICTION_KIND.into(),
            subject: cohort(),
            payload_digest: prediction_payload_digest(cohort(), predicted_bps, 10).unwrap(),
            policy_digest: None,
            causal_parents: vec![],
        });
        records.push(EvidenceEnvelope {
            record_hash: outcome_ref,
            kind: OUTCOME_KIND.into(),
            subject: prediction_ref,
            payload_digest: outcome_payload_digest(prediction_ref, observed, 20).unwrap(),
            policy_digest: None,
            causal_parents: vec![prediction_ref],
        });
    }
    (samples, records)
}

#[test]
fn references_are_not_confidence_or_coverage() {
    for refs in [vec![], vec![cohort()]] {
        let (assessment, record) = arkhe_metacognition::assess(cohort(), cohort(), refs);
        assert_eq!(assessment.confidence_bps, None);
        assert_eq!(assessment.evidence_coverage_bps, None);
        assert_eq!(record.confidence_bps, None);
    }
}

#[test]
fn empty_history_has_no_invented_metrics() {
    let reader = EvidenceReader::from_snapshot(vec![]).unwrap();
    let (report, record) = calibrate_history(cohort(), 20, &[], &reader).unwrap();
    assert_eq!(report.status(), HistoryStatus::InsufficientHistory);
    assert_eq!(report.count(), 0);
    assert_eq!(report.brier_score_ppm(), None);
    assert_eq!(report.expected_calibration_error_bps(), None);
    assert_eq!(record.confidence_bps, None);
}

#[test]
fn perfect_and_completely_wrong_predictions_have_expected_scores() {
    for (rows, brier, ece) in [
        (vec![(0, false), (10_000, true)], 0, 0),
        (vec![(10_000, false), (0, true)], 1_000_000, 10_000),
    ] {
        let (samples, records) = fixture(&rows);
        let reader = EvidenceReader::from_snapshot(records).unwrap();
        let (report, record) = calibrate_history(cohort(), 2, &samples, &reader).unwrap();
        assert_eq!(report.brier_score_ppm(), Some(brier));
        assert_eq!(report.expected_calibration_error_bps(), Some(ece));
        assert_eq!(report.status(), HistoryStatus::DescriptiveMetricsAvailable);
        assert_eq!(record.output_digest, report.object_digest());
        assert_eq!(record.input_digest, report.history_digest());
        assert_eq!(record.confidence_bps, None);
        assert_eq!(report.bins()[0].count, 1);
        assert_eq!(report.bins()[9].count, 1);
    }
}

#[test]
fn balanced_half_probability_history_is_calibrated_but_uncertain() {
    let (samples, records) = fixture(&[(5000, true), (5000, false)]);
    let (report, _) = calibrate_history(
        cohort(),
        20,
        &samples,
        &EvidenceReader::from_snapshot(records).unwrap(),
    )
    .unwrap();
    assert_eq!(report.brier_score_ppm(), Some(250_000));
    assert_eq!(report.expected_calibration_error_bps(), Some(0));
    assert_eq!(report.observed_success_bps(), Some(5000));
    assert_eq!(report.mean_prediction_bps(), Some(5000));
    assert_eq!(report.status(), HistoryStatus::InsufficientHistory);
}

#[test]
fn changing_order_preserves_history_and_report_digests() {
    let (mut samples, records) = fixture(&[(1250, true), (8750, false), (10_000, true)]);
    let reader = EvidenceReader::from_snapshot(records).unwrap();
    let (a, ar) = calibrate_history(cohort(), 3, &samples, &reader).unwrap();
    samples.reverse();
    let (b, br) = calibrate_history(cohort(), 3, &samples, &reader).unwrap();
    assert_eq!(a, b);
    assert_eq!(ar.digest(), br.digest());
    let (c, _) = calibrate_history(cohort(), 4, &samples, &reader).unwrap();
    assert_eq!(a.history_digest(), c.history_digest());
    assert_ne!(a.object_digest(), c.object_digest());
}

#[test]
fn missing_prediction_or_outcome_fails_closed() {
    for drop in [0, 1] {
        let (samples, mut records) = fixture(&[(5000, true)]);
        records.remove(drop);
        let reader = EvidenceReader::from_snapshot(records).unwrap();
        assert!(calibrate_history(cohort(), 1, &samples, &reader).is_err());
    }
}

#[test]
fn duplicate_prediction_or_reused_outcome_cannot_inflate_sample_count() {
    let (samples, records) = fixture(&[(5000, true), (5000, false)]);
    let reader = EvidenceReader::from_snapshot(records).unwrap();
    let repeated = vec![samples[0].clone(), samples[0].clone()];
    assert!(calibrate_history(cohort(), 2, &repeated, &reader).is_err());
    let mut reused = samples;
    reused[1].outcome_ref = reused[0].outcome_ref;
    assert!(calibrate_history(cohort(), 2, &reused, &reader).is_err());
}

#[test]
fn altered_predictions_outcomes_and_timestamps_cannot_reuse_payload_bindings() {
    let (samples, records) = fixture(&[(5000, true)]);
    let reader = EvidenceReader::from_snapshot(records).unwrap();
    for mutation in 0..4 {
        let mut changed = samples.clone();
        match mutation {
            0 => changed[0].predicted_bps = 9000,
            1 => changed[0].observed = false,
            2 => changed[0].predicted_at = 9,
            _ => changed[0].resolved_at = 21,
        }
        assert!(calibrate_history(cohort(), 1, &changed, &reader).is_err());
    }
}

#[test]
fn wrong_cohort_kind_subject_or_policy_is_rejected() {
    let (samples, records) = fixture(&[(5000, true)]);
    for mutation in 0..5 {
        let mut changed = records.clone();
        match mutation {
            0 => changed[0].subject = Digest32::ZERO,
            1 => changed[1].kind = "other".into(),
            2 => changed[1].subject = Digest32::ZERO,
            3 => changed[1].policy_digest = Some(cohort()),
            _ => changed[1].causal_parents.clear(),
        }
        let reader = EvidenceReader::from_snapshot(changed).unwrap();
        assert!(calibrate_history(cohort(), 1, &samples, &reader).is_err());
    }
}

#[test]
fn invalid_probability_time_or_threshold_is_rejected() {
    assert!(prediction_payload_digest(cohort(), 10_001, 10).is_err());
    let (mut samples, records) = fixture(&[(5000, true)]);
    let reader = EvidenceReader::from_snapshot(records).unwrap();
    assert!(calibrate_history(cohort(), 0, &samples, &reader).is_err());
    assert!(calibrate_history(Digest32::ZERO, 1, &samples, &reader).is_err());
    samples[0].resolved_at = samples[0].predicted_at;
    assert!(calibrate_history(cohort(), 1, &samples, &reader).is_err());
}

#[test]
fn assess_cohort_with_calibration_populates_confidence_and_binds_refs_when_sufficient() {
    let (samples, records) = fixture(&[(8200, true), (8400, true), (8600, false), (8800, true)]);
    let candidate_present = samples[0].prediction_ref;
    let candidate_missing = Digest32::blake3(b"test", b"unadmitted-ref");
    let reader = EvidenceReader::from_snapshot(records).unwrap();
    let input = Digest32::blake3(b"test", b"input");
    let output = Digest32::blake3(b"test", b"output");

    let (assessment, report, record) = arkhe_metacognition::assess_cohort_with_calibration(
        input,
        output,
        vec![candidate_present, candidate_missing],
        cohort(),
        8500,
        4,
        &samples,
        &reader,
    )
    .unwrap();

    assert_eq!(report.status(), HistoryStatus::DescriptiveMetricsAvailable);
    assert_eq!(
        assessment.calibration_status,
        HistoryStatus::DescriptiveMetricsAvailable
    );
    assert_eq!(assessment.sample_count, 4);
    // 3 successes out of 4 in bin 8 (8000..=8999) => 7500 bps.
    assert_eq!(assessment.confidence_bps, Some(7500));
    // 1 of 2 candidate evidence_refs present in snapshot => 5000 bps.
    assert_eq!(assessment.evidence_coverage_bps, Some(5000));
    assert_eq!(record.confidence_bps, Some(7500));
    assert_eq!(record.input_digest, input);
    assert_eq!(record.output_digest, output);
    assert!(assessment
        .uncertainty
        .contains(&report.object_digest().to_hex()));
    assert_eq!(
        record.uncertainty_note.as_deref(),
        Some(assessment.uncertainty.as_str())
    );
    assert!(record.evidence_refs.contains(&candidate_present));
    assert!(record.evidence_refs.contains(&candidate_missing));
    for sample in &samples {
        assert!(record.evidence_refs.contains(&sample.prediction_ref));
        assert!(record.evidence_refs.contains(&sample.outcome_ref));
    }
}

#[test]
fn assess_cohort_with_calibration_returns_none_on_insufficient_history() {
    let (samples, records) = fixture(&[(8500, true), (8600, true)]);
    let reader = EvidenceReader::from_snapshot(records).unwrap();
    let input = Digest32::blake3(b"test", b"input-low");
    let output = Digest32::blake3(b"test", b"output-low");

    let (assessment, report, record) = arkhe_metacognition::assess_cohort_with_calibration(
        input,
        output,
        vec![samples[0].prediction_ref],
        cohort(),
        8500,
        10,
        &samples,
        &reader,
    )
    .unwrap();

    assert_eq!(report.status(), HistoryStatus::InsufficientHistory);
    assert_eq!(
        assessment.calibration_status,
        HistoryStatus::InsufficientHistory
    );
    assert_eq!(assessment.confidence_bps, None);
    assert_eq!(record.confidence_bps, None);
    assert_eq!(assessment.evidence_coverage_bps, Some(10_000));
    assert!(assessment
        .uncertainty
        .contains("insufficient cohort history"));
    assert!(assessment
        .uncertainty
        .contains(&report.object_digest().to_hex()));
}

#[test]
fn assess_cohort_with_calibration_returns_none_for_empty_candidate_bin() {
    let (samples, records) = fixture(&[(1500, true), (1800, false), (1200, true)]);
    let reader = EvidenceReader::from_snapshot(records).unwrap();
    let input = Digest32::blake3(b"test", b"input-empty-bin");
    let output = Digest32::blake3(b"test", b"output-empty-bin");

    // Candidate predicted_bps = 9500 falls in bin 9, which has 0 samples even though
    // cohort total count (3) meets minimum_samples (3).
    let (assessment, report, record) = arkhe_metacognition::assess_cohort_with_calibration(
        input,
        output,
        vec![],
        cohort(),
        9500,
        3,
        &samples,
        &reader,
    )
    .unwrap();

    assert_eq!(report.status(), HistoryStatus::DescriptiveMetricsAvailable);
    assert_eq!(assessment.confidence_bps, None);
    assert_eq!(record.confidence_bps, None);
    assert_eq!(assessment.evidence_coverage_bps, None);
    assert!(assessment.uncertainty.contains("empty bin 9"));
    assert!(assessment
        .uncertainty
        .contains(&report.object_digest().to_hex()));
}

#[test]
fn assess_cohort_with_calibration_rejects_out_of_range_predicted_bps() {
    let reader = EvidenceReader::from_snapshot(vec![]).unwrap();
    let err = arkhe_metacognition::assess_cohort_with_calibration(
        cohort(),
        cohort(),
        vec![],
        cohort(),
        10_001,
        1,
        &[],
        &reader,
    )
    .unwrap_err();
    assert_eq!(err, "invalid predicted_bps");
}

#[test]
fn assess_with_calibration_reports_empirical_metrics_and_insufficient_history() {
    use arkhe_metacognition::{assess_with_calibration, CalibrationContext};

    let input_digest = Digest32::blake3(b"test:in", b"query-1");
    let output_digest = Digest32::blake3(b"test:out", b"answer-1");

    // Sufficient resolved cohort: perfect calibration (Brier = 0, ECE = 0).
    let (samples, records) = fixture(&[(0, false), (10_000, true), (10_000, true)]);
    let reader = EvidenceReader::from_snapshot(records).unwrap();
    let ctx = CalibrationContext {
        cohort: cohort(),
        minimum_samples: 3,
        samples: &samples,
        evidence: &reader,
    };
    let (assessment, wer) =
        assess_with_calibration(input_digest, output_digest, vec![], Some(&ctx)).unwrap();
    assert_eq!(
        assessment.calibration_status,
        HistoryStatus::DescriptiveMetricsAvailable
    );
    assert_eq!(assessment.brier_score_ppm, Some(0));
    assert_eq!(assessment.expected_calibration_error_bps, Some(0));
    assert_eq!(assessment.confidence_bps, Some(10_000));
    assert_eq!(assessment.evidence_coverage_bps, Some(10_000));
    assert_eq!(wer.confidence_bps, Some(10_000));
    assert!(assessment.uncertainty.contains("calibrated_cohort"));
    assert_eq!(wer.evidence_refs.len(), 1);

    // Below minimum sample threshold: explicit insufficient_history and None confidence.
    let insufficient_ctx = CalibrationContext {
        cohort: cohort(),
        minimum_samples: 10,
        samples: &samples,
        evidence: &reader,
    };
    let (low_assessment, low_wer) =
        assess_with_calibration(input_digest, output_digest, vec![], Some(&insufficient_ctx))
            .unwrap();
    assert_eq!(
        low_assessment.calibration_status,
        HistoryStatus::InsufficientHistory
    );
    assert_eq!(low_assessment.confidence_bps, None);
    assert_eq!(low_wer.confidence_bps, None);
    assert_eq!(low_assessment.evidence_coverage_bps, Some(3000));
    assert!(low_assessment.uncertainty.contains("insufficient_history"));
    assert!(low_assessment
        .uncertainty
        .contains("3 of 10 resolved cohort samples"));
}
