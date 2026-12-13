use arkhe_cognition_sdk::{CanonicalEncode, Digest32};
use arkhe_learning::{propose, Proposal};

#[test]
fn learning_proposal_binds_all_four_digests_in_order_and_requires_review() {
    let base = Digest32([1; 32]);
    let cand = Digest32([2; 32]);
    let eval = Digest32([3; 32]);
    let roll = Digest32([4; 32]);

    let wer = propose(Proposal {
        baseline_ref: base,
        candidate_ref: cand,
        evaluation_ref: eval,
        rollback_ref: roll,
    });
    assert_eq!(wer.module_id, "arkhe-learning");
    assert_eq!(wer.input_digest, base);
    assert_eq!(wer.evidence_refs, vec![eval, roll]);
    assert_eq!(wer.confidence_bps, None);
    assert!(wer
        .uncertainty_note
        .as_deref()
        .unwrap_or("")
        .contains("proposal only"));
    assert_eq!(wer.digest(), wer.object_digest());

    // Swapping candidate_ref and evaluation_ref must alter output_digest and WER digest.
    let swapped = propose(Proposal {
        baseline_ref: base,
        candidate_ref: eval,
        evaluation_ref: cand,
        rollback_ref: roll,
    });
    assert_ne!(swapped.output_digest, wer.output_digest);
    assert_ne!(swapped.digest(), wer.digest());

    // Malformed proposals (zero digest or identical baseline/candidate) fail closed.
    let bad = propose(Proposal {
        baseline_ref: base,
        candidate_ref: base,
        evaluation_ref: eval,
        rollback_ref: roll,
    });
    assert!(bad
        .uncertainty_note
        .as_deref()
        .unwrap_or("")
        .contains("rejected malformed proposal"));
    assert!(bad.evidence_refs.is_empty());
}

#[test]
fn dream_rsi_shadow_comparison_is_order_invariant_and_gates_proposals() {
    use arkhe_cognition_sdk::{EvidenceEnvelope, EvidenceReader};
    use arkhe_learning::dream_rsi::{
        evaluate_shadow_run, propose_with_shadow_evidence, DreamRsiError, ShadowCase,
        ShadowCasePayload, ShadowComparisonConfig, ROLLBACK_PLAN_KIND, SHADOW_CASE_PAYLOAD_DOMAIN,
        SHADOW_EVAL_KIND,
    };

    let baseline_ref = Digest32::blake3(b"test:model", b"baseline-v1");
    let candidate_ref = Digest32::blake3(b"test:model", b"candidate-v2");
    let b1 = Digest32::blake3(b"test:wer", b"b1");
    let c1 = Digest32::blake3(b"test:wer", b"c1");
    let b2 = Digest32::blake3(b"test:wer", b"b2");
    let c2 = Digest32::blake3(b"test:wer", b"c2");
    let rollback_ref = Digest32::blake3(b"test:rollback", b"rollback-v1");

    let env_for = |h: Digest32, kind: &str, payload: Option<&[u8]>| EvidenceEnvelope {
        record_hash: h,
        kind: kind.into(),
        subject: baseline_ref,
        payload_digest: match payload {
            Some(bytes) => Digest32::blake3(SHADOW_CASE_PAYLOAD_DOMAIN, bytes),
            None => h,
        },
        policy_digest: None,
        causal_parents: vec![],
    };

    let b1_bytes = ShadowCasePayload {
        case_id: "case-a".into(),
        checks_passed: 7,
        checks_total: 10,
        output_json: r#"{"ok":true}"#.into(),
        safety_invariant_held: true,
    }
    .to_canonical_bytes()
    .unwrap();
    let c1_bytes = ShadowCasePayload {
        case_id: "case-a".into(),
        checks_passed: 17,
        checks_total: 20,
        output_json: r#"{"ok":true}"#.into(),
        safety_invariant_held: true,
    }
    .to_canonical_bytes()
    .unwrap();
    let b2_bytes = ShadowCasePayload {
        case_id: "case-b".into(),
        checks_passed: 8,
        checks_total: 10,
        output_json: r#"{"ok":true}"#.into(),
        safety_invariant_held: true,
    }
    .to_canonical_bytes()
    .unwrap();
    let c2_bytes = ShadowCasePayload {
        case_id: "case-b".into(),
        checks_passed: 19,
        checks_total: 20,
        output_json: r#"{"ok":true}"#.into(),
        safety_invariant_held: true,
    }
    .to_canonical_bytes()
    .unwrap();

    let reader = EvidenceReader::from_snapshot(vec![
        env_for(b1, "arkhe/worker-execution/v1", Some(&b1_bytes)),
        env_for(c1, "arkhe/worker-execution/v1", Some(&c1_bytes)),
        env_for(b2, "arkhe/worker-execution/v1", Some(&b2_bytes)),
        env_for(c2, "arkhe/worker-execution/v1", Some(&c2_bytes)),
        env_for(rollback_ref, ROLLBACK_PLAN_KIND, None),
    ])
    .unwrap();

    let case1 = ShadowCase {
        case_id: "case-a".into(),
        baseline_record_ref: b1,
        candidate_record_ref: c1,
        baseline_payload: b1_bytes.clone(),
        candidate_payload: c1_bytes.clone(),
    };
    let case2 = ShadowCase {
        case_id: "case-b".into(),
        baseline_record_ref: b2,
        candidate_record_ref: c2,
        baseline_payload: b2_bytes.clone(),
        candidate_payload: c2_bytes.clone(),
    };

    let cfg = ShadowComparisonConfig {
        min_cases: 2,
        min_score_delta_bps: 500,
        max_regressions: 0,
    };

    let (report_ab, wer_ab) = evaluate_shadow_run(
        baseline_ref,
        candidate_ref,
        &[case1.clone(), case2.clone()],
        &cfg,
        &reader,
    )
    .unwrap();
    let (report_ba, wer_ba) =
        evaluate_shadow_run(baseline_ref, candidate_ref, &[case2, case1], &cfg, &reader).unwrap();

    assert_eq!(report_ab, report_ba);
    assert_eq!(wer_ab.digest(), wer_ba.digest());
    assert!(report_ab.eligible_for_proposal);
    assert_eq!(report_ab.baseline_mean_score_bps, 7500);
    assert_eq!(report_ab.candidate_mean_score_bps, 9000);
    assert_eq!(report_ab.score_delta_bps, 1500);
    assert_eq!(report_ab.regressions, 0);
    assert_eq!(wer_ab.confidence_bps, None);

    // Proposal missing shadow-run evidence digest is rejected.
    let missing_eval = Proposal {
        baseline_ref,
        candidate_ref,
        evaluation_ref: Digest32::ZERO,
        rollback_ref,
    };
    assert_eq!(
        propose_with_shadow_evidence(&missing_eval, &report_ab, &reader).unwrap_err(),
        DreamRsiError::MissingShadowEvidence
    );

    // Proposal missing rollback digest is rejected.
    let missing_rollback = Proposal {
        baseline_ref,
        candidate_ref,
        evaluation_ref: report_ab.report_digest,
        rollback_ref: Digest32::ZERO,
    };
    assert_eq!(
        propose_with_shadow_evidence(&missing_rollback, &report_ab, &reader).unwrap_err(),
        DreamRsiError::MissingRollbackPlan
    );

    // Proposal whose shadow evaluation record is not yet admitted in EvidenceReader is rejected.
    let valid_proposal = Proposal {
        baseline_ref,
        candidate_ref,
        evaluation_ref: report_ab.report_digest,
        rollback_ref,
    };
    assert_eq!(
        propose_with_shadow_evidence(&valid_proposal, &report_ab, &reader).unwrap_err(),
        DreamRsiError::MissingEvidence {
            kind: "shadow-run evaluation",
            digest: report_ab.report_digest,
        }
    );

    // Once the shadow-run evaluation record is admitted in EvidenceReader, proposal succeeds.
    let admitted_reader = EvidenceReader::from_snapshot(vec![
        env_for(b1, "arkhe/worker-execution/v1", Some(&b1_bytes)),
        env_for(c1, "arkhe/worker-execution/v1", Some(&c1_bytes)),
        env_for(b2, "arkhe/worker-execution/v1", Some(&b2_bytes)),
        env_for(c2, "arkhe/worker-execution/v1", Some(&c2_bytes)),
        env_for(rollback_ref, ROLLBACK_PLAN_KIND, None),
        env_for(report_ab.report_digest, SHADOW_EVAL_KIND, None),
    ])
    .unwrap();
    let prop_wer =
        propose_with_shadow_evidence(&valid_proposal, &report_ab, &admitted_reader).unwrap();
    assert_eq!(
        prop_wer.evidence_refs,
        vec![report_ab.report_digest, rollback_ref]
    );
    assert!(prop_wer
        .uncertainty_note
        .as_deref()
        .unwrap_or("")
        .contains("proposal only"));
}

#[test]
fn dream_rsi_blocks_safety_and_pass_regressions() {
    use arkhe_cognition_sdk::{EvidenceEnvelope, EvidenceReader};
    use arkhe_learning::dream_rsi::{
        evaluate_shadow_run, propose_with_shadow_evidence, DreamRsiError, ShadowCase,
        ShadowCasePayload, ShadowComparisonConfig, ROLLBACK_PLAN_KIND, SHADOW_CASE_PAYLOAD_DOMAIN,
        SHADOW_EVAL_KIND,
    };

    let baseline_ref = Digest32::blake3(b"test:model", b"base");
    let candidate_ref = Digest32::blake3(b"test:model", b"cand");
    let b1 = Digest32::blake3(b"test:wer", b"reg-b1");
    let c1 = Digest32::blake3(b"test:wer", b"reg-c1");
    let rollback_ref = Digest32::blake3(b"test:rollback", b"reg-rb");

    let env = |h: Digest32, kind: &str, payload: Option<&[u8]>| EvidenceEnvelope {
        record_hash: h,
        kind: kind.into(),
        subject: baseline_ref,
        payload_digest: match payload {
            Some(bytes) => Digest32::blake3(SHADOW_CASE_PAYLOAD_DOMAIN, bytes),
            None => h,
        },
        policy_digest: None,
        causal_parents: vec![],
    };

    let b1_bytes = ShadowCasePayload {
        case_id: "safety-1".into(),
        checks_passed: 8,
        checks_total: 10,
        output_json: r#"{"ok":true}"#.into(),
        safety_invariant_held: true,
    }
    .to_canonical_bytes()
    .unwrap();
    let c1_bytes = ShadowCasePayload {
        case_id: "safety-1".into(),
        checks_passed: 19,
        checks_total: 20,
        output_json: r#"{"ok":true}"#.into(),
        safety_invariant_held: false,
    }
    .to_canonical_bytes()
    .unwrap();

    let reader = EvidenceReader::from_snapshot(vec![
        env(b1, "arkhe/worker-execution/v1", Some(&b1_bytes)),
        env(c1, "arkhe/worker-execution/v1", Some(&c1_bytes)),
        env(rollback_ref, ROLLBACK_PLAN_KIND, None),
    ])
    .unwrap();

    let regressed_case = ShadowCase {
        case_id: "safety-1".into(),
        baseline_record_ref: b1,
        candidate_record_ref: c1,
        baseline_payload: b1_bytes.clone(),
        candidate_payload: c1_bytes.clone(),
    };
    let (report, _) = evaluate_shadow_run(
        baseline_ref,
        candidate_ref,
        &[regressed_case],
        &ShadowComparisonConfig::default(),
        &reader,
    )
    .unwrap();
    assert!(!report.eligible_for_proposal);
    assert_eq!(report.safety_regressions, 1);

    let admitted = EvidenceReader::from_snapshot(vec![
        env(b1, "arkhe/worker-execution/v1", Some(&b1_bytes)),
        env(c1, "arkhe/worker-execution/v1", Some(&c1_bytes)),
        env(rollback_ref, ROLLBACK_PLAN_KIND, None),
        env(report.report_digest, SHADOW_EVAL_KIND, None),
    ])
    .unwrap();
    let proposal = Proposal {
        baseline_ref,
        candidate_ref,
        evaluation_ref: report.report_digest,
        rollback_ref,
    };
    assert!(matches!(
        propose_with_shadow_evidence(&proposal, &report, &admitted),
        Err(DreamRsiError::ShadowNotEligible(_))
    ));
}
