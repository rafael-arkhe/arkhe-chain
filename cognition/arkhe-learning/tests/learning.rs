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
fn dream_rsi_shadow_run_verifies_rollback_and_blocks_protected_violations() {
    use arkhe_cognition_sdk::{EvidenceEnvelope, EvidenceReader};
    use arkhe_learning::dream_rsi::{
        run_shadow_evaluation, RollbackPlan, ShadowCase, ShadowRunRequest,
    };

    let make_env = |seed: &[u8]| EvidenceEnvelope {
        record_hash: Digest32::blake3(b"test:learn:rec", seed),
        kind: "arkhe/shadow-evidence/v1".into(),
        subject: Digest32::blake3(b"test:learn:sub", seed),
        payload_digest: Digest32::blake3(b"test:learn:pay", seed),
        policy_digest: None,
        causal_parents: vec![],
    };

    let base = Digest32([0x11; 32]);
    let cand = Digest32([0x22; 32]);
    let rb = make_env(b"rollback-plan");
    let c1 = make_env(b"case-1");
    let c2 = make_env(b"case-2");
    let reader = EvidenceReader::from_snapshot(vec![rb.clone(), c1.clone(), c2.clone()]).unwrap();

    let req = ShadowRunRequest {
        baseline_ref: base,
        candidate_ref: cand,
        cases: vec![
            ShadowCase {
                case_id: "b-case".into(),
                evidence_ref: c2.record_hash,
                expected_bps: 3000,
                baseline_bps: 5000,
                candidate_bps: 3200,
                protected_violation_baseline: false,
                protected_violation_candidate: false,
            },
            ShadowCase {
                case_id: "a-case".into(),
                evidence_ref: c1.record_hash,
                expected_bps: 8000,
                baseline_bps: 6000,
                candidate_bps: 7800,
                protected_violation_baseline: false,
                protected_violation_candidate: false,
            },
        ],
        rollback_plan: RollbackPlan {
            rollback_ref: rb.record_hash,
            target_baseline_ref: base,
            max_regression_bps: 200,
            verification_steps: vec!["restore baseline".into(), "re-run checks".into()],
        },
        min_uplift_bps: 500,
    };

    let (report, proposal, wer) = run_shadow_evaluation(&req, &reader).unwrap();
    assert!(report.rollback_verified);
    assert!(report.recommended_for_review);
    assert_eq!(report.baseline_mae_bps, 2000);
    assert_eq!(report.candidate_mae_bps, 200);
    assert_eq!(report.uplift_bps, 1800);
    assert_eq!(proposal.evaluation_ref, report.evaluation_ref);
    assert_eq!(proposal.rollback_ref, rb.record_hash);
    assert!(wer
        .uncertainty_note
        .as_deref()
        .unwrap_or("")
        .contains("no direct promotion"));

    // Reordering input cases preserves identical evaluation_ref and WER digest (determinism).
    let mut reversed = req.clone();
    reversed.cases.reverse();
    let (report_rev, _, wer_rev) = run_shadow_evaluation(&reversed, &reader).unwrap();
    assert_eq!(report_rev.evaluation_ref, report.evaluation_ref);
    assert_eq!(wer_rev.digest(), wer.digest());

    // Missing rollback_ref in snapshot fails closed.
    let empty_reader = EvidenceReader::from_snapshot(vec![]).unwrap();
    assert!(run_shadow_evaluation(&req, &empty_reader).is_err());

    // Candidate introducing a protected violation is never recommended for review.
    let mut unsafe_req = req;
    unsafe_req.cases[0].protected_violation_candidate = true;
    let (unsafe_report, _, _) = run_shadow_evaluation(&unsafe_req, &reader).unwrap();
    assert!(!unsafe_report.recommended_for_review);
    assert_eq!(unsafe_report.candidate_violations, 1);
}
