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
        let (assessment, record) =
            arkhe_metacognition::assess_with_snapshot(cohort(), cohort(), refs, None);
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
fn unified_assess_derives_empirical_confidence_and_evidence_coverage() {
    let (samples, records) = fixture(&[(7200, true), (7400, true), (7600, false), (7800, true)]);
    let history_reader = EvidenceReader::from_snapshot(records).unwrap();
    let (report, _) = calibrate_history(cohort(), 4, &samples, &history_reader).unwrap();
    let report_digest = report.object_digest();

    let report_envelope = EvidenceEnvelope {
        record_hash: report_digest,
        kind: arkhe_metacognition::self_model::CALIBRATION_REPORT_KIND.into(),
        subject: cohort(),
        payload_digest: report_digest,
        policy_digest: None,
        causal_parents: vec![],
    };
    let cited_a = Digest32::blake3(b"test:cited", b"a");
    let cited_missing = Digest32::blake3(b"test:cited", b"missing");
    let cited_a_envelope = EvidenceEnvelope {
        record_hash: cited_a,
        kind: "observed".into(),
        subject: cohort(),
        payload_digest: cited_a,
        policy_digest: None,
        causal_parents: vec![],
    };
    let reader = EvidenceReader::from_snapshot(vec![report_envelope, cited_a_envelope]).unwrap();

    // Hot-path assess only receives the report envelope + candidate refs, NOT raw history.
    let (assessment, record) = arkhe_metacognition::assess_with_snapshot(
        cohort(),
        Digest32::blake3(b"test:out", b"1"),
        vec![cited_a, cited_missing],
        Some(arkhe_metacognition::CalibrationSnapshotContext {
            report: Some(&report),
            predicted_bps: 7500,
            evidence: &reader,
        }),
    );
    // 3/4 successes in bin 7000..=7999 -> 7500 bps.
    assert_eq!(assessment.confidence_bps, Some(7500));
    assert_eq!(record.confidence_bps, Some(7500));
    assert_eq!(
        assessment.calibration_status,
        HistoryStatus::DescriptiveMetricsAvailable
    );
    assert_eq!(assessment.sample_count, 4);
    assert_eq!(assessment.brier_score_ppm, report.brier_score_ppm());
    assert_eq!(
        assessment.expected_calibration_error_bps,
        report.expected_calibration_error_bps()
    );
    // 1 of 2 candidate evidence_refs verified in snapshot -> 5000 bps.
    assert_eq!(assessment.evidence_coverage_bps, Some(5000));
    assert!(assessment
        .uncertainty
        .contains(&report.history_digest().to_hex()));
    assert!(assessment.uncertainty.contains("samples=4"));
    assert!(record.evidence_refs.contains(&report_digest));

    // Empty candidate refs -> evidence_coverage_bps is None.
    let (no_refs, _) = arkhe_metacognition::assess_with_snapshot(
        cohort(),
        Digest32::blake3(b"test:out", b"2"),
        vec![],
        Some(arkhe_metacognition::CalibrationSnapshotContext {
            report: Some(&report),
            predicted_bps: 7500,
            evidence: &reader,
        }),
    );
    assert_eq!(no_refs.confidence_bps, Some(7500));
    assert_eq!(no_refs.evidence_coverage_bps, None);

    // Empty bin (2000..=2999 has 0 samples) -> fails closed to None.
    let (empty_bin, _) = arkhe_metacognition::assess_with_snapshot(
        cohort(),
        Digest32::blake3(b"test:out", b"3"),
        vec![cited_a],
        Some(arkhe_metacognition::CalibrationSnapshotContext {
            report: Some(&report),
            predicted_bps: 2500,
            evidence: &reader,
        }),
    );
    assert_eq!(empty_bin.confidence_bps, None);
    assert_eq!(empty_bin.evidence_coverage_bps, Some(10_000));
}

#[test]
fn unified_assess_fails_closed_on_tampered_or_insufficient_report() {
    let (samples, records) = fixture(&[(8000, true), (8200, true)]);
    let history_reader = EvidenceReader::from_snapshot(records).unwrap();
    let (insufficient, _) = calibrate_history(cohort(), 10, &samples, &history_reader).unwrap();
    let insuf_digest = insufficient.object_digest();

    let insuf_env = EvidenceEnvelope {
        record_hash: insuf_digest,
        kind: arkhe_metacognition::self_model::CALIBRATION_REPORT_KIND.into(),
        subject: cohort(),
        payload_digest: insuf_digest,
        policy_digest: None,
        causal_parents: vec![],
    };
    let reader = EvidenceReader::from_snapshot(vec![insuf_env]).unwrap();

    // InsufficientHistory -> confidence_bps is None, staleness surfaced.
    let (assessment, _) = arkhe_metacognition::assess_with_snapshot(
        cohort(),
        Digest32::blake3(b"test:out", b"insuf"),
        vec![],
        Some(arkhe_metacognition::CalibrationSnapshotContext {
            report: Some(&insufficient),
            predicted_bps: 8100,
            evidence: &reader,
        }),
    );
    assert_eq!(assessment.confidence_bps, None);
    assert!(assessment
        .uncertainty
        .contains(&insufficient.history_digest().to_hex()));
    assert!(assessment.uncertainty.contains("samples=2"));

    // Tampered report (JSON mutated after envelope admission) -> fails closed.
    let mut json_val = serde_json::to_value(&insufficient).unwrap();
    json_val["status"] = serde_json::json!("DescriptiveMetricsAvailable");
    let tampered: arkhe_metacognition::self_model::CalibrationReport =
        serde_json::from_value(json_val).unwrap();
    let (tampered_assessment, _) = arkhe_metacognition::assess_with_snapshot(
        cohort(),
        Digest32::blake3(b"test:out", b"tampered"),
        vec![],
        Some(arkhe_metacognition::CalibrationSnapshotContext {
            report: Some(&tampered),
            predicted_bps: 8100,
            evidence: &reader,
        }),
    );
    assert_eq!(tampered_assessment.confidence_bps, None);
    assert!(tampered_assessment
        .uncertainty
        .contains("verification failed"));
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

#[test]
fn incremental_accumulator_matches_calibrate_history_across_empty_insufficient_and_calibrated() {
    use arkhe_metacognition::self_model::{
        advance_calibration_accumulator, CohortAccumulator, CALIBRATION_REPORT_KIND,
    };

    // 1. Empty cohort: incremental matches calibrate_history metrics and uses v2 domain separation.
    let empty_reader = EvidenceReader::from_snapshot(vec![]).unwrap();
    let (batch_empty, _) = calibrate_history(cohort(), 4, &[], &empty_reader).unwrap();
    let (acc_empty, inc_empty, rec_empty) =
        advance_calibration_accumulator(None, None, cohort(), 4, &[], &empty_reader).unwrap();
    assert_eq!(inc_empty.status(), batch_empty.status());
    assert_eq!(inc_empty.count(), batch_empty.count());
    assert_eq!(inc_empty.brier_score_ppm(), batch_empty.brier_score_ppm());
    assert_eq!(
        inc_empty.expected_calibration_error_bps(),
        batch_empty.expected_calibration_error_bps()
    );
    assert_eq!(
        inc_empty.mean_prediction_bps(),
        batch_empty.mean_prediction_bps()
    );
    assert_eq!(
        inc_empty.observed_success_bps(),
        batch_empty.observed_success_bps()
    );
    assert_eq!(inc_empty.bins(), batch_empty.bins());
    assert_ne!(inc_empty.history_digest(), batch_empty.history_digest());
    assert_eq!(acc_empty.count, 0);
    assert!(rec_empty.evidence_refs.is_empty());

    // 2. Step-by-step incremental ingestion across insufficient -> calibrated cohorts.
    let probabilities = [
        (0, false),
        (1250, true),
        (5000, false),
        (7200, true),
        (7600, false),
        (8750, true),
        (10_000, true),
    ];
    let (samples, records) = fixture(&probabilities);
    let minimum_samples = 4;

    let mut acc: Option<CohortAccumulator> = None;
    let mut prev_report_env: Option<EvidenceEnvelope> = None;

    for (idx, sample) in samples.iter().enumerate() {
        // Provide ONLY the previous snapshot envelope + the 2 new pair envelopes (O(1)).
        let mut step_envelopes = vec![records[idx * 2].clone(), records[idx * 2 + 1].clone()];
        let prev_digest = prev_report_env.as_ref().map(|env| env.record_hash);
        if let Some(env) = prev_report_env.clone() {
            step_envelopes.push(env);
        }
        let step_reader = EvidenceReader::from_snapshot(step_envelopes).unwrap();
        let (next_acc, inc_report, inc_record) = advance_calibration_accumulator(
            acc.as_ref(),
            prev_digest,
            cohort(),
            minimum_samples,
            std::slice::from_ref(sample),
            &step_reader,
        )
        .unwrap();

        // Compare against full-history calibrate_history on prefix 0..=idx.
        let full_reader =
            EvidenceReader::from_snapshot(records[..=(idx * 2 + 1)].to_vec()).unwrap();
        let (full_report, _) =
            calibrate_history(cohort(), minimum_samples, &samples[..=idx], &full_reader).unwrap();

        assert_eq!(inc_report.status(), full_report.status());
        assert_eq!(inc_report.count(), full_report.count());
        assert_eq!(inc_report.brier_score_ppm(), full_report.brier_score_ppm());
        assert_eq!(
            inc_report.expected_calibration_error_bps(),
            full_report.expected_calibration_error_bps()
        );
        assert_eq!(
            inc_report.mean_prediction_bps(),
            full_report.mean_prediction_bps()
        );
        assert_eq!(
            inc_report.observed_success_bps(),
            full_report.observed_success_bps()
        );
        assert_eq!(inc_report.bins(), full_report.bins());
        // Domain separation: v2 chained history_digest never collides with legacy v1 digest.
        assert_ne!(inc_report.history_digest(), full_report.history_digest());

        // WorkerExecutionRecord binds previous snapshot digest + only the 2 new pair refs.
        let expected_refs: Vec<Digest32> = prev_digest
            .into_iter()
            .chain([sample.prediction_ref, sample.outcome_ref])
            .collect();
        assert_eq!(inc_record.evidence_refs, expected_refs);
        assert_eq!(inc_record.input_digest, inc_report.history_digest());
        assert_eq!(inc_record.output_digest, inc_report.object_digest());

        let report_digest = inc_report.object_digest();
        prev_report_env = Some(EvidenceEnvelope {
            record_hash: report_digest,
            kind: CALIBRATION_REPORT_KIND.into(),
            subject: cohort(),
            payload_digest: report_digest,
            policy_digest: None,
            causal_parents: vec![inc_record.digest()],
        });
        acc = Some(next_acc);
    }

    // 3. Full replay from sequence 1 (no checkpoint) matches step-by-step chained digest exactly.
    let all_reader = EvidenceReader::from_snapshot(records).unwrap();
    let (rebuilt_acc, rebuilt_report, _) = advance_calibration_accumulator(
        None,
        None,
        cohort(),
        minimum_samples,
        &samples,
        &all_reader,
    )
    .unwrap();
    let final_acc = acc.unwrap();
    assert_eq!(rebuilt_acc, final_acc);
    assert_eq!(
        rebuilt_report.object_digest(),
        prev_report_env.unwrap().record_hash
    );
}

#[test]
fn incremental_accumulator_rejects_corrupt_state_and_missing_previous_snapshot() {
    use arkhe_metacognition::self_model::{advance_calibration_accumulator, CohortAccumulator};

    let (samples, records) = fixture(&[(6000, true)]);
    let reader = EvidenceReader::from_snapshot(records).unwrap();

    // Missing previous snapshot envelope in EvidenceReader fails closed.
    let acc = CohortAccumulator::new(cohort()).unwrap();
    let missing_snap = Digest32::blake3(b"test:missing-snap", b"1");
    assert!(advance_calibration_accumulator(
        Some(&acc),
        Some(missing_snap),
        cohort(),
        2,
        &samples,
        &reader,
    )
    .is_err());

    // Corrupt accumulator count mismatch fails closed.
    let mut corrupt = acc.clone();
    corrupt.count = 5;
    assert!(
        advance_calibration_accumulator(Some(&corrupt), None, cohort(), 2, &samples, &reader)
            .is_err()
    );

    // Wrong cohort fails closed.
    let other_cohort = Digest32::blake3(b"test:cohort", b"other");
    assert!(
        advance_calibration_accumulator(Some(&acc), None, other_cohort, 2, &samples, &reader)
            .is_err()
    );
}

#[test]
fn selective_risk_decreases_under_calibrated_abstention() {
    // 1. Empty history has no invented selective risk.
    let empty_reader = EvidenceReader::from_snapshot(vec![]).unwrap();
    let (empty_report, _) = calibrate_history(cohort(), 4, &[], &empty_reader).unwrap();
    assert_eq!(empty_report.selective_risk_bps(), None);
    assert_eq!(empty_report.selective_risk_at_threshold_bps(5_000), None);

    // 2. Calibrated predictions: high-confidence bin succeeds, low-confidence bin fails.
    //    Overall error rate = 50% (5000 bps), while AURC and abstention risk are strictly lower.
    let calibrated_rows = [
        (9_500, true),
        (9_200, true),
        (9_100, true),
        (9_400, true),
        (1_200, false),
        (1_500, false),
        (1_800, false),
        (1_100, false),
    ];
    let (cal_samples, cal_records) = fixture(&calibrated_rows);
    let cal_reader = EvidenceReader::from_snapshot(cal_records).unwrap();
    let (cal_report, _) = calibrate_history(cohort(), 4, &cal_samples, &cal_reader).unwrap();
    let cal_selective_risk = cal_report
        .selective_risk_bps()
        .expect("selective_risk_bps must be populated for non-empty history");
    let cal_abstain_risk = cal_report
        .selective_risk_at_threshold_bps(5_000)
        .expect("selective_risk_at_threshold_bps must be populated");

    // 3. Flat / unmonitored baseline with identical 50% outcome distribution but constant confidence.
    let flat_rows = [
        (8_000, true),
        (8_000, true),
        (8_000, true),
        (8_000, true),
        (8_000, false),
        (8_000, false),
        (8_000, false),
        (8_000, false),
    ];
    let (flat_samples, flat_records) = fixture(&flat_rows);
    let flat_reader = EvidenceReader::from_snapshot(flat_records).unwrap();
    let (flat_report, _) = calibrate_history(cohort(), 4, &flat_samples, &flat_reader).unwrap();
    let flat_selective_risk = flat_report
        .selective_risk_bps()
        .expect("flat selective_risk_bps");

    // 4. Inverted / miscalibrated predictions: high confidence fails, low confidence succeeds.
    let inverted_rows = [
        (9_500, false),
        (9_200, false),
        (9_100, false),
        (9_400, false),
        (1_200, true),
        (1_500, true),
        (1_800, true),
        (1_100, true),
    ];
    let (inv_samples, inv_records) = fixture(&inverted_rows);
    let inv_reader = EvidenceReader::from_snapshot(inv_records).unwrap();
    let (inv_report, _) = calibrate_history(cohort(), 4, &inv_samples, &inv_reader).unwrap();
    let inv_selective_risk = inv_report
        .selective_risk_bps()
        .expect("inverted selective_risk_bps");

    // Under calibrated abstention, selective risk strictly decreases vs flat and inverted regimes.
    assert_eq!(cal_abstain_risk, 0);
    assert_eq!(cal_selective_risk, 2_500);
    assert_eq!(flat_selective_risk, 5_000);
    assert_eq!(inv_selective_risk, 7_500);
    assert!(cal_selective_risk < flat_selective_risk);
    assert!(flat_selective_risk < inv_selective_risk);
}
