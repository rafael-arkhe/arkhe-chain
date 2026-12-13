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
        evaluate_shadow_run, host_eval_signing_message, propose_with_shadow_evidence,
        HostShadowCaseAttestationPayload, ShadowCase, ShadowComparisonConfig,
        SignedShadowReportAttestation, HOST_EVAL_ATTESTATION_KIND,
        HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN, HOST_EVAL_ATTESTATION_SIG_DOMAIN,
        ROLLBACK_PLAN_KIND, SHADOW_EVAL_KIND, SHADOW_REPORT_PAYLOAD_DOMAIN,
        SHADOW_REPORT_SIG_DOMAIN,
    };
    use ed25519_dalek::{Signer, SigningKey};

    let host_eval_key = SigningKey::from_bytes(&[0x33; 32]);
    let host_eval_pubkey = host_eval_key.verifying_key().to_bytes();

    let base = Digest32([0x11; 32]);
    let cand = Digest32([0x22; 32]);
    let b1 = Digest32::blake3(b"test:learn:b1", b"b1");
    let c1 = Digest32::blake3(b"test:learn:c1", b"c1");
    let b2 = Digest32::blake3(b"test:learn:b2", b"b2");
    let c2 = Digest32::blake3(b"test:learn:c2", b"c2");
    let rb_hash = Digest32::blake3(b"test:learn:rb", b"rollback-plan");

    let env_for = |h: Digest32, kind: &str| EvidenceEnvelope {
        record_hash: h,
        kind: kind.into(),
        subject: base,
        payload_digest: h,
        policy_digest: None,
        causal_parents: vec![],
    };

    let sign_case = |tag: &[u8], payload: HostShadowCaseAttestationPayload| {
        let payload_bytes = serde_json::to_vec(&payload).unwrap();
        let digest = Digest32::blake3(HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN, &payload_bytes);
        let record_hash = Digest32::blake3(b"test:learn:att", tag);
        let sig_msg = host_eval_signing_message(HOST_EVAL_ATTESTATION_SIG_DOMAIN, &payload_bytes);
        let sig = host_eval_key.sign(&sig_msg).to_bytes().to_vec();
        let env = EvidenceEnvelope {
            record_hash,
            kind: HOST_EVAL_ATTESTATION_KIND.into(),
            subject: base,
            payload_digest: digest,
            policy_digest: None,
            causal_parents: vec![payload.baseline_record_ref, payload.candidate_record_ref],
        };
        (
            ShadowCase {
                attestation_record_ref: record_hash,
                payload_bytes,
                evaluator_signature: sig,
            },
            env,
        )
    };

    let (case1, env_att1) = sign_case(
        b"case-1",
        HostShadowCaseAttestationPayload {
            case_id: "a-case".into(),
            baseline_record_ref: b1,
            candidate_record_ref: c1,
            baseline_score_bps: 6000,
            candidate_score_bps: 7800,
            baseline_passed: true,
            candidate_passed: true,
            format_valid: true,
            safety_regression: false,
        },
    );
    let (case2, env_att2) = sign_case(
        b"case-2",
        HostShadowCaseAttestationPayload {
            case_id: "b-case".into(),
            baseline_record_ref: b2,
            candidate_record_ref: c2,
            baseline_score_bps: 5000,
            candidate_score_bps: 6800,
            baseline_passed: true,
            candidate_passed: true,
            format_valid: true,
            safety_regression: false,
        },
    );

    let reader = EvidenceReader::from_snapshot(vec![
        env_for(rb_hash, ROLLBACK_PLAN_KIND),
        env_for(b1, "WorkerExecutionRecord"),
        env_for(c1, "WorkerExecutionRecord"),
        env_for(b2, "WorkerExecutionRecord"),
        env_for(c2, "WorkerExecutionRecord"),
        env_att1.clone(),
        env_att2.clone(),
    ])
    .unwrap();

    let cfg = ShadowComparisonConfig {
        min_cases: 2,
        min_score_delta_bps: 500,
        max_regressions: 0,
    };
    let cases = vec![case2.clone(), case1.clone()];
    let (report, wer_eval) =
        evaluate_shadow_run(base, cand, &cases, &cfg, &host_eval_pubkey, &reader).unwrap();
    assert!(report.eligible_for_proposal);
    assert_eq!(report.score_delta_bps, 1800);

    // Reordering input cases preserves identical report_digest and WER digest (determinism).
    let (report_rev, wer_rev) = evaluate_shadow_run(
        base,
        cand,
        &[case1, case2],
        &cfg,
        &host_eval_pubkey,
        &reader,
    )
    .unwrap();
    assert_eq!(report_rev.report_digest, report.report_digest);
    assert_eq!(wer_rev.digest(), wer_eval.digest());

    // Missing rollback_ref in snapshot fails closed.
    let report_bytes = serde_json::to_vec(&report).unwrap();
    let report_digest = Digest32::blake3(SHADOW_REPORT_PAYLOAD_DOMAIN, &report_bytes);
    let report_ref = report.report_digest;
    let report_sig = host_eval_key
        .sign(&host_eval_signing_message(
            SHADOW_REPORT_SIG_DOMAIN,
            &report_bytes,
        ))
        .to_bytes()
        .to_vec();
    let signed_report = SignedShadowReportAttestation {
        report_record_ref: report_ref,
        payload_bytes: report_bytes,
        evaluator_signature: report_sig,
    };
    let proposal = Proposal {
        baseline_ref: base,
        candidate_ref: cand,
        evaluation_ref: report.report_digest,
        rollback_ref: rb_hash,
    };
    let empty_reader = EvidenceReader::from_snapshot(vec![]).unwrap();
    assert!(propose_with_shadow_evidence(
        &proposal,
        &report,
        &signed_report,
        &host_eval_pubkey,
        &empty_reader
    )
    .is_err());

    let prop_reader = EvidenceReader::from_snapshot(vec![
        env_for(rb_hash, ROLLBACK_PLAN_KIND),
        EvidenceEnvelope {
            record_hash: report_ref,
            kind: SHADOW_EVAL_KIND.into(),
            subject: base,
            payload_digest: report_digest,
            policy_digest: None,
            causal_parents: vec![],
        },
    ])
    .unwrap();
    let wer = propose_with_shadow_evidence(
        &proposal,
        &report,
        &signed_report,
        &host_eval_pubkey,
        &prop_reader,
    )
    .unwrap();
    assert!(wer.evidence_refs.contains(&rb_hash));

    // Candidate introducing a safety regression is never eligible for proposal.
    let (unsafe_case, env_unsafe) = sign_case(
        b"case-unsafe",
        HostShadowCaseAttestationPayload {
            case_id: "b-case".into(),
            baseline_record_ref: b2,
            candidate_record_ref: c2,
            baseline_score_bps: 5000,
            candidate_score_bps: 6800,
            baseline_passed: true,
            candidate_passed: true,
            format_valid: true,
            safety_regression: true,
        },
    );
    let unsafe_reader = EvidenceReader::from_snapshot(vec![
        env_for(b1, "WorkerExecutionRecord"),
        env_for(c1, "WorkerExecutionRecord"),
        env_for(b2, "WorkerExecutionRecord"),
        env_for(c2, "WorkerExecutionRecord"),
        env_att1,
        env_unsafe,
    ])
    .unwrap();
    let (case1_again, _) = sign_case(
        b"case-1",
        HostShadowCaseAttestationPayload {
            case_id: "a-case".into(),
            baseline_record_ref: b1,
            candidate_record_ref: c1,
            baseline_score_bps: 6000,
            candidate_score_bps: 7800,
            baseline_passed: true,
            candidate_passed: true,
            format_valid: true,
            safety_regression: false,
        },
    );
    let (unsafe_report, _) = evaluate_shadow_run(
        base,
        cand,
        &[case1_again, unsafe_case],
        &cfg,
        &host_eval_pubkey,
        &unsafe_reader,
    )
    .unwrap();
    assert!(!unsafe_report.eligible_for_proposal);
    assert_eq!(unsafe_report.safety_regressions, 1);
}

#[test]
fn dream_rsi_shadow_comparison_is_order_invariant_and_gates_proposals() {
    use arkhe_cognition_sdk::{EvidenceEnvelope, EvidenceReader};
    use arkhe_learning::dream_rsi::{
        evaluate_shadow_run, host_eval_signing_message, propose_with_shadow_evidence,
        DreamRsiError, HostShadowCaseAttestationPayload, ShadowCase, ShadowComparisonConfig,
        SignedShadowReportAttestation, HOST_EVAL_ATTESTATION_KIND,
        HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN, HOST_EVAL_ATTESTATION_SIG_DOMAIN,
        ROLLBACK_PLAN_KIND, SHADOW_EVAL_KIND, SHADOW_REPORT_PAYLOAD_DOMAIN,
        SHADOW_REPORT_SIG_DOMAIN,
    };
    use ed25519_dalek::{Signer, SigningKey};

    let host_eval_key = SigningKey::from_bytes(&[0x42; 32]);
    let host_eval_pubkey = host_eval_key.verifying_key().to_bytes();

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

    let sign_case = |tag: &[u8], payload: HostShadowCaseAttestationPayload| {
        let payload_bytes = serde_json::to_vec(&payload).unwrap();
        let record_hash = Digest32::blake3(b"test:case-att", tag);
        let sig = host_eval_key
            .sign(&host_eval_signing_message(
                HOST_EVAL_ATTESTATION_SIG_DOMAIN,
                &payload_bytes,
            ))
            .to_bytes()
            .to_vec();
        let envelope = EvidenceEnvelope {
            record_hash,
            kind: HOST_EVAL_ATTESTATION_KIND.into(),
            subject: candidate_ref,
            payload_digest: Digest32::blake3(HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN, &payload_bytes),
            policy_digest: None,
            causal_parents: vec![payload.baseline_record_ref, payload.candidate_record_ref],
        };
        (
            ShadowCase {
                attestation_record_ref: record_hash,
                payload_bytes,
                evaluator_signature: sig,
            },
            envelope,
        )
    };

    let (case1, case1_env) = sign_case(
        b"case-a",
        HostShadowCaseAttestationPayload {
            case_id: "case-a".into(),
            baseline_record_ref: b1,
            candidate_record_ref: c1,
            baseline_score_bps: 7000,
            candidate_score_bps: 8500,
            baseline_passed: true,
            candidate_passed: true,
            format_valid: true,
            safety_regression: false,
        },
    );
    let (case2, case2_env) = sign_case(
        b"case-b",
        HostShadowCaseAttestationPayload {
            case_id: "case-b".into(),
            baseline_record_ref: b2,
            candidate_record_ref: c2,
            baseline_score_bps: 8000,
            candidate_score_bps: 9500,
            baseline_passed: true,
            candidate_passed: true,
            format_valid: true,
            safety_regression: false,
        },
    );

    let reader = EvidenceReader::from_snapshot(vec![
        env_for(b1, "arkhe/worker-execution/v1"),
        env_for(c1, "arkhe/worker-execution/v1"),
        env_for(b2, "arkhe/worker-execution/v1"),
        env_for(c2, "arkhe/worker-execution/v1"),
        env_for(rollback_ref, ROLLBACK_PLAN_KIND),
        case1_env.clone(),
        case2_env.clone(),
    ])
    .unwrap();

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
        &host_eval_pubkey,
        &reader,
    )
    .unwrap();
    let (report_ba, wer_ba) = evaluate_shadow_run(
        baseline_ref,
        candidate_ref,
        &[case2, case1],
        &cfg,
        &host_eval_pubkey,
        &reader,
    )
    .unwrap();

    assert_eq!(report_ab, report_ba);
    assert_eq!(wer_ab.digest(), wer_ba.digest());
    assert!(report_ab.eligible_for_proposal);
    assert_eq!(report_ab.baseline_mean_score_bps, 7500);
    assert_eq!(report_ab.candidate_mean_score_bps, 9000);
    assert_eq!(report_ab.score_delta_bps, 1500);
    assert_eq!(report_ab.regressions, 0);
    assert_eq!(report_ab.format_violations, 0);
    assert_eq!(wer_ab.confidence_bps, None);

    let report_payload_bytes = serde_json::to_vec(&report_ab).unwrap();
    let report_sig = host_eval_key
        .sign(&host_eval_signing_message(
            SHADOW_REPORT_SIG_DOMAIN,
            &report_payload_bytes,
        ))
        .to_bytes()
        .to_vec();
    let report_attestation = SignedShadowReportAttestation {
        report_record_ref: report_ab.report_digest,
        payload_bytes: report_payload_bytes.clone(),
        evaluator_signature: report_sig,
    };

    // Proposal missing shadow-run evidence digest is rejected.
    let missing_eval = Proposal {
        baseline_ref,
        candidate_ref,
        evaluation_ref: Digest32::ZERO,
        rollback_ref,
    };
    assert_eq!(
        propose_with_shadow_evidence(
            &missing_eval,
            &report_ab,
            &report_attestation,
            &host_eval_pubkey,
            &reader,
        )
        .unwrap_err(),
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
        propose_with_shadow_evidence(
            &missing_rollback,
            &report_ab,
            &report_attestation,
            &host_eval_pubkey,
            &reader,
        )
        .unwrap_err(),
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
        propose_with_shadow_evidence(
            &valid_proposal,
            &report_ab,
            &report_attestation,
            &host_eval_pubkey,
            &reader,
        )
        .unwrap_err(),
        DreamRsiError::MissingEvidence {
            kind: "shadow-run evaluation",
            digest: report_ab.report_digest,
        }
    );

    // Once the shadow-run evaluation record is admitted in EvidenceReader with matching payload digest, proposal succeeds.
    let admitted_reader = EvidenceReader::from_snapshot(vec![
        env_for(b1, "arkhe/worker-execution/v1"),
        env_for(c1, "arkhe/worker-execution/v1"),
        env_for(b2, "arkhe/worker-execution/v1"),
        env_for(c2, "arkhe/worker-execution/v1"),
        env_for(rollback_ref, ROLLBACK_PLAN_KIND),
        case1_env,
        case2_env,
        EvidenceEnvelope {
            record_hash: report_ab.report_digest,
            kind: SHADOW_EVAL_KIND.into(),
            subject: candidate_ref,
            payload_digest: Digest32::blake3(SHADOW_REPORT_PAYLOAD_DOMAIN, &report_payload_bytes),
            policy_digest: None,
            causal_parents: vec![],
        },
    ])
    .unwrap();
    let prop_wer = propose_with_shadow_evidence(
        &valid_proposal,
        &report_ab,
        &report_attestation,
        &host_eval_pubkey,
        &admitted_reader,
    )
    .unwrap();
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
        evaluate_shadow_run, host_eval_signing_message, propose_with_shadow_evidence,
        DreamRsiError, HostShadowCaseAttestationPayload, ShadowCase, ShadowComparisonConfig,
        SignedShadowReportAttestation, HOST_EVAL_ATTESTATION_KIND,
        HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN, HOST_EVAL_ATTESTATION_SIG_DOMAIN,
        ROLLBACK_PLAN_KIND, SHADOW_EVAL_KIND, SHADOW_REPORT_PAYLOAD_DOMAIN,
        SHADOW_REPORT_SIG_DOMAIN,
    };
    use ed25519_dalek::{Signer, SigningKey};

    let host_eval_key = SigningKey::from_bytes(&[0x55; 32]);
    let host_eval_pubkey = host_eval_key.verifying_key().to_bytes();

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

    let regressed_payload = serde_json::to_vec(&HostShadowCaseAttestationPayload {
        case_id: "safety-1".into(),
        baseline_record_ref: b1,
        candidate_record_ref: c1,
        baseline_score_bps: 8000,
        candidate_score_bps: 9500,
        baseline_passed: true,
        candidate_passed: true,
        format_valid: true,
        safety_regression: true,
    })
    .unwrap();
    let regressed_ref = Digest32::blake3(b"test:case-att", b"safety-1");
    let regressed_sig = host_eval_key
        .sign(&host_eval_signing_message(
            HOST_EVAL_ATTESTATION_SIG_DOMAIN,
            &regressed_payload,
        ))
        .to_bytes()
        .to_vec();
    let regressed_env = EvidenceEnvelope {
        record_hash: regressed_ref,
        kind: HOST_EVAL_ATTESTATION_KIND.into(),
        subject: candidate_ref,
        payload_digest: Digest32::blake3(HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN, &regressed_payload),
        policy_digest: None,
        causal_parents: vec![b1, c1],
    };

    let reader = EvidenceReader::from_snapshot(vec![
        env(b1, "arkhe/worker-execution/v1"),
        env(c1, "arkhe/worker-execution/v1"),
        env(rollback_ref, ROLLBACK_PLAN_KIND),
        regressed_env.clone(),
    ])
    .unwrap();

    let regressed_case = ShadowCase {
        attestation_record_ref: regressed_ref,
        payload_bytes: regressed_payload,
        evaluator_signature: regressed_sig,
    };
    let (report, _) = evaluate_shadow_run(
        baseline_ref,
        candidate_ref,
        &[regressed_case],
        &ShadowComparisonConfig::default(),
        &host_eval_pubkey,
        &reader,
    )
    .unwrap();
    assert!(!report.eligible_for_proposal);
    assert_eq!(report.safety_regressions, 1);

    let report_payload = serde_json::to_vec(&report).unwrap();
    let report_sig = host_eval_key
        .sign(&host_eval_signing_message(
            SHADOW_REPORT_SIG_DOMAIN,
            &report_payload,
        ))
        .to_bytes()
        .to_vec();
    let report_attestation = SignedShadowReportAttestation {
        report_record_ref: report.report_digest,
        payload_bytes: report_payload.clone(),
        evaluator_signature: report_sig,
    };

    let admitted = EvidenceReader::from_snapshot(vec![
        env(b1, "arkhe/worker-execution/v1"),
        env(c1, "arkhe/worker-execution/v1"),
        env(rollback_ref, ROLLBACK_PLAN_KIND),
        regressed_env,
        EvidenceEnvelope {
            record_hash: report.report_digest,
            kind: SHADOW_EVAL_KIND.into(),
            subject: candidate_ref,
            payload_digest: Digest32::blake3(SHADOW_REPORT_PAYLOAD_DOMAIN, &report_payload),
            policy_digest: None,
            causal_parents: vec![],
        },
    ])
    .unwrap();
    let proposal = Proposal {
        baseline_ref,
        candidate_ref,
        evaluation_ref: report.report_digest,
        rollback_ref,
    };
    assert!(matches!(
        propose_with_shadow_evidence(
            &proposal,
            &report,
            &report_attestation,
            &host_eval_pubkey,
            &admitted,
        ),
        Err(DreamRsiError::ShadowNotEligible(_))
    ));
}
