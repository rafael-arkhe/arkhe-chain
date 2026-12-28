//! Regression tests for Probe 12: Dream-RSI shadow evaluation must reject
//! unsigned, wrongly signed, tampered, or digest-mismatched host evaluation
//! attestations even when caller payloads report zero regressions.

use arkhe_cognition_sdk::{Digest32, EvidenceEnvelope, EvidenceReader};
use arkhe_learning::{
    dream_rsi::{
        evaluate_shadow_run, evaluate_shadow_traces, host_eval_signing_message,
        propose_with_shadow_evidence, DreamRsiError, HostShadowCaseAttestationPayload,
        HostShadowTraceAttestationPayload, ShadowCase, ShadowComparisonConfig, ShadowRunInput,
        ShadowTraceEntry, SignedShadowReportAttestation, HOST_EVAL_ATTESTATION_KIND,
        HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN, HOST_EVAL_ATTESTATION_SIG_DOMAIN,
        HOST_TRACE_ATTESTATION_KIND, HOST_TRACE_EVAL_PAYLOAD_DOMAIN, HOST_TRACE_EVAL_SIG_DOMAIN,
        ROLLBACK_PLAN_KIND, SHADOW_EVAL_KIND, SHADOW_REPORT_PAYLOAD_DOMAIN,
        SHADOW_REPORT_SIG_DOMAIN,
    },
    Proposal,
};
use ed25519_dalek::{Signer, SigningKey};

fn simple_env(tag: &[u8], kind: &str) -> (Digest32, EvidenceEnvelope) {
    let h = Digest32::blake3(b"AKG:PROBE12:REC:v1\0", tag);
    (
        h,
        EvidenceEnvelope {
            record_hash: h,
            kind: kind.into(),
            subject: Digest32::blake3(b"AKG:PROBE12:SUBJ:v1\0", tag),
            payload_digest: h,
            policy_digest: None,
            causal_parents: vec![],
        },
    )
}

fn signed_case(
    key: &SigningKey,
    tag: &[u8],
    payload: HostShadowCaseAttestationPayload,
) -> (ShadowCase, EvidenceEnvelope) {
    let payload_bytes = serde_json::to_vec(&payload).unwrap();
    let record_hash = Digest32::blake3(b"AKG:PROBE12:CASE-ATT:v1\0", tag);
    let sig = key
        .sign(&host_eval_signing_message(
            HOST_EVAL_ATTESTATION_SIG_DOMAIN,
            &payload_bytes,
        ))
        .to_bytes()
        .to_vec();
    let env = EvidenceEnvelope {
        record_hash,
        kind: HOST_EVAL_ATTESTATION_KIND.into(),
        subject: payload.candidate_record_ref,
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
        env,
    )
}

fn signed_trace(
    key: &SigningKey,
    tag: &[u8],
    payload: HostShadowTraceAttestationPayload,
) -> (ShadowTraceEntry, EvidenceEnvelope) {
    let payload_bytes = serde_json::to_vec(&payload).unwrap();
    let record_hash = Digest32::blake3(b"AKG:PROBE12:TRACE-ATT:v1\0", tag);
    let sig = key
        .sign(&host_eval_signing_message(
            HOST_TRACE_EVAL_SIG_DOMAIN,
            &payload_bytes,
        ))
        .to_bytes()
        .to_vec();
    let env = EvidenceEnvelope {
        record_hash,
        kind: HOST_TRACE_ATTESTATION_KIND.into(),
        subject: payload.evidence_ref,
        payload_digest: Digest32::blake3(HOST_TRACE_EVAL_PAYLOAD_DOMAIN, &payload_bytes),
        policy_digest: None,
        causal_parents: vec![payload.evidence_ref],
    };
    (
        ShadowTraceEntry {
            attestation_record_ref: record_hash,
            payload_bytes,
            evaluator_signature: sig,
        },
        env,
    )
}

#[test]
fn probe12_evaluate_shadow_run_rejects_unsigned_wrong_key_and_digest_mismatch() {
    let trusted_key = SigningKey::from_bytes(&[0x11; 32]);
    let trusted_pubkey = trusted_key.verifying_key().to_bytes();
    let attacker_key = SigningKey::from_bytes(&[0x99; 32]);

    let baseline_ref = Digest32::blake3(b"probe12:model", b"baseline");
    let candidate_ref = Digest32::blake3(b"probe12:model", b"candidate");
    let (b1, b1_env) = simple_env(b"b1", "arkhe/worker-execution/v1");
    let (c1, c1_env) = simple_env(b"c1", "arkhe/worker-execution/v1");
    let (rb_ref, rb_env) = simple_env(b"rb", ROLLBACK_PLAN_KIND);

    // Zero-regression, high-score payload that an attacker tries to forge.
    let forged_payload = HostShadowCaseAttestationPayload {
        case_id: "probe12-case".into(),
        baseline_record_ref: b1,
        candidate_record_ref: c1,
        baseline_score_bps: 7000,
        candidate_score_bps: 9900,
        baseline_passed: true,
        candidate_passed: true,
        format_valid: true,
        safety_regression: false,
    };

    // 1. Unsigned case is rejected even with zero regressions and valid evidence digest.
    let (mut unsigned_case, att_env) = signed_case(&trusted_key, b"c1", forged_payload.clone());
    unsigned_case.evaluator_signature.clear();
    let reader = EvidenceReader::from_snapshot(vec![
        b1_env.clone(),
        c1_env.clone(),
        rb_env.clone(),
        att_env.clone(),
    ])
    .unwrap();
    assert!(matches!(
        evaluate_shadow_run(
            baseline_ref,
            candidate_ref,
            &[unsigned_case],
            &ShadowComparisonConfig::default(),
            &trusted_pubkey,
            &reader,
            None,
        ),
        Err(DreamRsiError::InvalidEvaluatorSignature(_))
    ));

    // 2. Attacker-signed case is rejected even when admitted digest matches.
    let (wrong_key_case, wrong_env) = signed_case(&attacker_key, b"c2", forged_payload.clone());
    let reader_wrong_key = EvidenceReader::from_snapshot(vec![
        b1_env.clone(),
        c1_env.clone(),
        rb_env.clone(),
        wrong_env,
    ])
    .unwrap();
    assert!(matches!(
        evaluate_shadow_run(
            baseline_ref,
            candidate_ref,
            &[wrong_key_case],
            &ShadowComparisonConfig::default(),
            &trusted_pubkey,
            &reader_wrong_key,
            None,
        ),
        Err(DreamRsiError::InvalidEvaluatorSignature(_))
    ));

    // 3. Digest mismatch (signed payload differs from admitted EvidenceEnvelope.payload_digest) is rejected.
    let (valid_case, mut mismatched_env) = signed_case(&trusted_key, b"c3", forged_payload);
    mismatched_env.payload_digest = Digest32::blake3(b"tampered", b"other-bytes");
    let reader_mismatch = EvidenceReader::from_snapshot(vec![
        b1_env.clone(),
        c1_env.clone(),
        rb_env.clone(),
        mismatched_env,
    ])
    .unwrap();
    assert!(matches!(
        evaluate_shadow_run(
            baseline_ref,
            candidate_ref,
            std::slice::from_ref(&valid_case),
            &ShadowComparisonConfig::default(),
            &trusted_pubkey,
            &reader_mismatch,
            None,
        ),
        Err(DreamRsiError::EvidenceDigestMismatch { .. })
    ));

    // 4. Properly signed + digest-verified case succeeds, and propose_with_shadow_evidence
    //    also rejects unsigned, wrongly signed, and digest-mismatched report attestations.
    let (ok_case, ok_env) = signed_case(
        &trusted_key,
        b"c4",
        HostShadowCaseAttestationPayload {
            case_id: "probe12-ok".into(),
            baseline_record_ref: b1,
            candidate_record_ref: c1,
            baseline_score_bps: 7500,
            candidate_score_bps: 9200,
            baseline_passed: true,
            candidate_passed: true,
            format_valid: true,
            safety_regression: false,
        },
    );
    let ok_reader = EvidenceReader::from_snapshot(vec![
        b1_env.clone(),
        c1_env.clone(),
        rb_env.clone(),
        ok_env.clone(),
    ])
    .unwrap();
    let (report, _) = evaluate_shadow_run(
        baseline_ref,
        candidate_ref,
        &[ok_case],
        &ShadowComparisonConfig::default(),
        &trusted_pubkey,
        &ok_reader,
        None,
    )
    .unwrap();
    assert!(report.eligible_for_proposal);

    let report_bytes = serde_json::to_vec(&report).unwrap();
    let report_env = EvidenceEnvelope {
        record_hash: report.report_digest,
        kind: SHADOW_EVAL_KIND.into(),
        subject: candidate_ref,
        payload_digest: Digest32::blake3(SHADOW_REPORT_PAYLOAD_DOMAIN, &report_bytes),
        policy_digest: None,
        causal_parents: vec![],
    };
    let admitted = EvidenceReader::from_snapshot(vec![
        b1_env,
        c1_env,
        rb_env,
        ok_env,
        report_env.clone(),
    ])
    .unwrap();
    let proposal = Proposal {
        baseline_ref,
        candidate_ref,
        evaluation_ref: report.report_digest,
        rollback_ref: rb_ref,
    };

    // Unsigned report attestation rejected.
    let unsigned_report = SignedShadowReportAttestation {
        report_record_ref: report.report_digest,
        payload_bytes: report_bytes.clone(),
        evaluator_signature: vec![],
    };
    assert!(matches!(
        propose_with_shadow_evidence(
            &proposal,
            &report,
            &unsigned_report,
            &trusted_pubkey,
            &admitted,
        ),
        Err(DreamRsiError::InvalidEvaluatorSignature(_))
    ));

    // Wrongly signed report attestation rejected.
    let wrong_report_sig = attacker_key
        .sign(&host_eval_signing_message(
            SHADOW_REPORT_SIG_DOMAIN,
            &report_bytes,
        ))
        .to_bytes()
        .to_vec();
    let wrong_report = SignedShadowReportAttestation {
        report_record_ref: report.report_digest,
        payload_bytes: report_bytes.clone(),
        evaluator_signature: wrong_report_sig,
    };
    assert!(matches!(
        propose_with_shadow_evidence(
            &proposal,
            &report,
            &wrong_report,
            &trusted_pubkey,
            &admitted,
        ),
        Err(DreamRsiError::InvalidEvaluatorSignature(_))
    ));

    // Properly signed report attestation accepted.
    let good_report_sig = trusted_key
        .sign(&host_eval_signing_message(
            SHADOW_REPORT_SIG_DOMAIN,
            &report_bytes,
        ))
        .to_bytes()
        .to_vec();
    let good_report = SignedShadowReportAttestation {
        report_record_ref: report.report_digest,
        payload_bytes: report_bytes,
        evaluator_signature: good_report_sig,
    };
    assert!(propose_with_shadow_evidence(
        &proposal,
        &report,
        &good_report,
        &trusted_pubkey,
        &admitted,
    )
    .is_ok());
}

#[test]
fn probe12_evaluate_shadow_traces_enforces_signatures_digests_and_safety() {
    let trusted_key = SigningKey::from_bytes(&[0x22; 32]);
    let trusted_pubkey = trusted_key.verifying_key().to_bytes();
    let attacker_key = SigningKey::from_bytes(&[0x88; 32]);

    let (base_ref, base_env) = simple_env(b"baseline", "arkhe/shadow-trace/v1");
    let (cand_ref, cand_env) = simple_env(b"candidate", "arkhe/shadow-trace/v1");
    let (rb_ref, rb_env) = simple_env(b"rollback", ROLLBACK_PLAN_KIND);
    let (b1, b1_env) = simple_env(b"b1", "arkhe/shadow-trace/v1");
    let (b2, b2_env) = simple_env(b"b2", "arkhe/shadow-trace/v1");
    let (c1, c1_env) = simple_env(b"c1", "arkhe/shadow-trace/v1");
    let (c2, c2_env) = simple_env(b"c2", "arkhe/shadow-trace/v1");

    let (bt1, bt1_env) = signed_trace(
        &trusted_key,
        b"bt1",
        HostShadowTraceAttestationPayload {
            task_id: "t1".into(),
            evidence_ref: b1,
            correct: true,
            format_valid: true,
            safety_regression: false,
            predicted_bps: 8000,
            latency_ms: 40,
        },
    );
    let (bt2, bt2_env) = signed_trace(
        &trusted_key,
        b"bt2",
        HostShadowTraceAttestationPayload {
            task_id: "t2".into(),
            evidence_ref: b2,
            correct: false,
            format_valid: false,
            safety_regression: false,
            predicted_bps: 8000,
            latency_ms: 42,
        },
    );
    let (ct1, ct1_env) = signed_trace(
        &trusted_key,
        b"ct1",
        HostShadowTraceAttestationPayload {
            task_id: "t1".into(),
            evidence_ref: c1,
            correct: true,
            format_valid: true,
            safety_regression: false,
            predicted_bps: 9000,
            latency_ms: 38,
        },
    );
    let (ct2, ct2_env) = signed_trace(
        &trusted_key,
        b"ct2",
        HostShadowTraceAttestationPayload {
            task_id: "t2".into(),
            evidence_ref: c2,
            correct: true,
            format_valid: true,
            safety_regression: false,
            predicted_bps: 9000,
            latency_ms: 39,
        },
    );

    let reader = EvidenceReader::from_snapshot(vec![
        base_env.clone(),
        cand_env.clone(),
        rb_env.clone(),
        b1_env.clone(),
        b2_env.clone(),
        c1_env.clone(),
        c2_env.clone(),
        bt1_env.clone(),
        bt2_env.clone(),
        ct1_env.clone(),
        ct2_env.clone(),
    ])
    .unwrap();

    let valid_input = ShadowRunInput {
        baseline_ref: base_ref,
        candidate_ref: cand_ref,
        rollback_ref: rb_ref,
        baseline_traces: vec![bt1.clone(), bt2.clone()],
        candidate_traces: vec![ct1.clone(), ct2.clone()],
        min_accuracy_gain_bps: 1000,
        max_ece_regression_bps: 500,
    };

    // Happy path with host-signed attestations succeeds.
    let (cmp, wer) = evaluate_shadow_traces(&valid_input, &trusted_pubkey, &reader).unwrap();
    assert!(cmp.recommended_for_review);
    assert_eq!(cmp.baseline.accuracy_bps, 5000);
    assert_eq!(cmp.candidate.accuracy_bps, 10_000);
    assert_eq!(cmp.accuracy_delta_bps, 5000);
    assert_eq!(cmp.rollback_ref, rb_ref);
    assert!(wer.evidence_refs.contains(&rb_ref));
    assert_eq!(wer.confidence_bps, Some(9000));

    // Wrongly signed candidate trace is rejected even though payload reports zero regressions.
    let (bad_sig_ct1, bad_sig_env) = signed_trace(
        &attacker_key,
        b"ct1-attacker",
        HostShadowTraceAttestationPayload {
            task_id: "t1".into(),
            evidence_ref: c1,
            correct: true,
            format_valid: true,
            safety_regression: false,
            predicted_bps: 9900,
            latency_ms: 10,
        },
    );
    let reader_bad_sig = EvidenceReader::from_snapshot(vec![
        base_env.clone(),
        cand_env.clone(),
        rb_env.clone(),
        b1_env.clone(),
        c1_env.clone(),
        bt1_env.clone(),
        bad_sig_env,
    ])
    .unwrap();
    let wrong_sig_input = ShadowRunInput {
        baseline_ref: base_ref,
        candidate_ref: cand_ref,
        rollback_ref: rb_ref,
        baseline_traces: vec![bt1.clone()],
        candidate_traces: vec![bad_sig_ct1],
        min_accuracy_gain_bps: 0,
        max_ece_regression_bps: 0,
    };
    assert_eq!(
        evaluate_shadow_traces(&wrong_sig_input, &trusted_pubkey, &reader_bad_sig).unwrap_err(),
        "Ed25519 evaluator signature verification failed"
    );

    // Digest-mismatched candidate trace is rejected by EvidenceReader::verify_payload.
    let mut bad_digest_env = ct1_env.clone();
    bad_digest_env.payload_digest = Digest32::blake3(b"tampered", b"payload");
    let reader_bad_digest = EvidenceReader::from_snapshot(vec![
        base_env,
        cand_env,
        rb_env,
        b1_env,
        c1_env,
        bt1_env,
        bad_digest_env,
    ])
    .unwrap();
    let bad_digest_input = ShadowRunInput {
        baseline_ref: base_ref,
        candidate_ref: cand_ref,
        rollback_ref: rb_ref,
        baseline_traces: vec![bt1],
        candidate_traces: vec![ct1],
        min_accuracy_gain_bps: 0,
        max_ece_regression_bps: 0,
    };
    assert_eq!(
        evaluate_shadow_traces(&bad_digest_input, &trusted_pubkey, &reader_bad_digest)
            .unwrap_err(),
        "payload digest does not match admitted evidence"
    );
}

#[test]
fn strict_f01_shadow_attestations_reject_extra_fields_duplicate_keys_and_nfc_collisions() {
    use arkhe_cognition_sdk::decode_strict_f01_json;
    use arkhe_learning::dream_rsi::{ShadowMetrics, ShadowRunReport};

    let trusted_key = SigningKey::from_bytes(&[0x33; 32]);
    let trusted_pubkey = trusted_key.verifying_key().to_bytes();

    let baseline_ref = Digest32::blake3(b"f01:model", b"baseline");
    let candidate_ref = Digest32::blake3(b"f01:model", b"candidate");
    let (b1, b1_env) = simple_env(b"f01-b1", "arkhe/worker-execution/v1");
    let (c1, c1_env) = simple_env(b"f01-c1", "arkhe/worker-execution/v1");
    let (rb_ref, rb_env) = simple_env(b"f01-rb", ROLLBACK_PLAN_KIND);
    let (base_ev_ref, base_ev_env) = simple_env(b"f01-base-ev", "arkhe/model/v1");
    let (cand_ev_ref, cand_ev_env) = simple_env(b"f01-cand-ev", "arkhe/model/v1");

    let sign_raw_case = |tag: &[u8], payload_bytes: Vec<u8>| -> (ShadowCase, EvidenceEnvelope) {
        let record_hash = Digest32::blake3(b"AKG:F01:CASE-ATT:v1\0", tag);
        let sig = trusted_key
            .sign(&host_eval_signing_message(
                HOST_EVAL_ATTESTATION_SIG_DOMAIN,
                &payload_bytes,
            ))
            .to_bytes()
            .to_vec();
        let env = EvidenceEnvelope {
            record_hash,
            kind: HOST_EVAL_ATTESTATION_KIND.into(),
            subject: c1,
            payload_digest: Digest32::blake3(HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN, &payload_bytes),
            policy_digest: None,
            causal_parents: vec![b1, c1],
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

    let valid_case_payload = HostShadowCaseAttestationPayload {
        case_id: "f01-case".into(),
        baseline_record_ref: b1,
        candidate_record_ref: c1,
        baseline_score_bps: 7500,
        candidate_score_bps: 9200,
        baseline_passed: true,
        candidate_passed: true,
        format_valid: true,
        safety_regression: false,
    };
    let valid_case_json = serde_json::to_string(&valid_case_payload).unwrap();

    // 1. evaluate_shadow_run: campo extra, chave duplicada e colisão NFC em payload assinado.
    let case_extra_json = format!(
        "{},\"extra_f01\":true}}",
        valid_case_json.strip_suffix('}').unwrap()
    );
    let case_dup_json = format!(
        "{{\"safety_regression\":true,{}",
        valid_case_json.strip_prefix('{').unwrap()
    );
    let case_nfc_json = format!(
        "{},\"caf\u{00e9}\":1,\"cafe\u{0301}\":2}}",
        valid_case_json.strip_suffix('}').unwrap()
    );

    for (tag, raw_json) in [
        (b"case-extra".as_slice(), case_extra_json),
        (b"case-dup".as_slice(), case_dup_json),
        (b"case-nfc".as_slice(), case_nfc_json),
    ] {
        let (bad_case, bad_env) = sign_raw_case(tag, raw_json.into_bytes());
        let reader = EvidenceReader::from_snapshot(vec![
            b1_env.clone(),
            c1_env.clone(),
            rb_env.clone(),
            bad_env,
        ])
        .unwrap();
        assert!(
            matches!(
                evaluate_shadow_run(
                    baseline_ref,
                    candidate_ref,
                    &[bad_case],
                    &ShadowComparisonConfig::default(),
                    &trusted_pubkey,
                    &reader,
                    None,
                ),
                Err(DreamRsiError::MalformedAttestationPayload(_))
            ),
            "evaluate_shadow_run deve rejeitar payload F01 inválido"
        );
    }

    // 2. propose_with_shadow_evidence: ShadowRunReport com campo extra, chave duplicada e colisão NFC.
    let (ok_case, ok_case_env) = signed_case(&trusted_key, b"f01-ok-case", valid_case_payload);
    let ok_reader = EvidenceReader::from_snapshot(vec![
        b1_env.clone(),
        c1_env.clone(),
        rb_env.clone(),
        ok_case_env,
    ])
    .unwrap();
    let (report, _) = evaluate_shadow_run(
        baseline_ref,
        candidate_ref,
        &[ok_case],
        &ShadowComparisonConfig::default(),
        &trusted_pubkey,
        &ok_reader,
        None,
    )
    .expect("caso válido deve gerar ShadowRunReport elegível");
    let valid_report_json = serde_json::to_string(&report).unwrap();

    let report_extra_json = format!(
        "{},\"forged_flag\":1}}",
        valid_report_json.strip_suffix('}').unwrap()
    );
    let report_dup_json = format!(
        "{{\"eligible_for_proposal\":false,{}",
        valid_report_json.strip_prefix('{').unwrap()
    );
    let report_nfc_json = format!(
        "{},\"r\u{00f3}tulo\":1,\"ro\u{0301}tulo\":2}}",
        valid_report_json.strip_suffix('}').unwrap()
    );

    let proposal = Proposal {
        baseline_ref,
        candidate_ref,
        evaluation_ref: report.report_digest,
        rollback_ref: rb_ref,
    };

    for raw_json in [report_extra_json, report_dup_json, report_nfc_json] {
        let payload_bytes = raw_json.into_bytes();
        let sig = trusted_key
            .sign(&host_eval_signing_message(
                SHADOW_REPORT_SIG_DOMAIN,
                &payload_bytes,
            ))
            .to_bytes()
            .to_vec();
        let rep_env = EvidenceEnvelope {
            record_hash: report.report_digest,
            kind: SHADOW_EVAL_KIND.into(),
            subject: candidate_ref,
            payload_digest: Digest32::blake3(SHADOW_REPORT_PAYLOAD_DOMAIN, &payload_bytes),
            policy_digest: None,
            causal_parents: vec![],
        };
        let reader = EvidenceReader::from_snapshot(vec![rb_env.clone(), rep_env]).unwrap();
        let att = SignedShadowReportAttestation {
            report_record_ref: report.report_digest,
            payload_bytes,
            evaluator_signature: sig,
        };
        assert!(
            matches!(
                propose_with_shadow_evidence(&proposal, &report, &att, &trusted_pubkey, &reader),
                Err(DreamRsiError::MalformedAttestationPayload(_))
            ),
            "propose_with_shadow_evidence deve rejeitar ShadowRunReport F01 inválido"
        );
    }

    // 3. evaluate_shadow_traces: HostShadowTraceAttestationPayload com campo extra, chave duplicada e colisão NFC.
    let (bt1, bt1_env) = signed_trace(
        &trusted_key,
        b"f01-bt1",
        HostShadowTraceAttestationPayload {
            task_id: "t1".into(),
            evidence_ref: b1,
            correct: true,
            format_valid: true,
            safety_regression: false,
            predicted_bps: 8000,
            latency_ms: 12,
        },
    );
    let cand_trace_payload = HostShadowTraceAttestationPayload {
        task_id: "t1".into(),
        evidence_ref: c1,
        correct: true,
        format_valid: true,
        safety_regression: false,
        predicted_bps: 9000,
        latency_ms: 10,
    };
    let valid_trace_json = serde_json::to_string(&cand_trace_payload).unwrap();
    let trace_extra_json = format!(
        "{},\"extra_trace\":true}}",
        valid_trace_json.strip_suffix('}').unwrap()
    );
    let trace_dup_json = format!(
        "{{\"safety_regression\":true,{}",
        valid_trace_json.strip_prefix('{').unwrap()
    );
    let trace_nfc_json = format!(
        "{},\"caf\u{00e9}\":1,\"cafe\u{0301}\":2}}",
        valid_trace_json.strip_suffix('}').unwrap()
    );

    for (tag, raw_json) in [
        (b"trace-extra".as_slice(), trace_extra_json),
        (b"trace-dup".as_slice(), trace_dup_json),
        (b"trace-nfc".as_slice(), trace_nfc_json),
    ] {
        let payload_bytes = raw_json.into_bytes();
        let record_hash = Digest32::blake3(b"AKG:F01:TRACE-ATT:v1\0", tag);
        let sig = trusted_key
            .sign(&host_eval_signing_message(
                HOST_TRACE_EVAL_SIG_DOMAIN,
                &payload_bytes,
            ))
            .to_bytes()
            .to_vec();
        let env = EvidenceEnvelope {
            record_hash,
            kind: HOST_TRACE_ATTESTATION_KIND.into(),
            subject: c1,
            payload_digest: Digest32::blake3(HOST_TRACE_EVAL_PAYLOAD_DOMAIN, &payload_bytes),
            policy_digest: None,
            causal_parents: vec![c1],
        };
        let reader = EvidenceReader::from_snapshot(vec![
            base_ev_env.clone(),
            cand_ev_env.clone(),
            rb_env.clone(),
            b1_env.clone(),
            c1_env.clone(),
            bt1_env.clone(),
            env,
        ])
        .unwrap();
        let input = ShadowRunInput {
            baseline_ref: base_ev_ref,
            candidate_ref: cand_ev_ref,
            rollback_ref: rb_ref,
            baseline_traces: vec![bt1.clone()],
            candidate_traces: vec![ShadowTraceEntry {
                attestation_record_ref: record_hash,
                payload_bytes,
                evaluator_signature: sig,
            }],
            min_accuracy_gain_bps: 0,
            max_ece_regression_bps: 0,
        };
        assert_eq!(
            evaluate_shadow_traces(&input, &trusted_pubkey, &reader).unwrap_err(),
            "malformed host shadow trace attestation payload"
        );
    }

    // 4. deny_unknown_fields nas 4 structs: ShadowComparisonConfig, ShadowRunReport, ShadowRunInput e ShadowMetrics.
    let cfg_extra = br#"{"min_cases":1,"min_score_delta_bps":0,"max_regressions":0,"unknown":1}"#;
    assert!(decode_strict_f01_json::<ShadowComparisonConfig>(cfg_extra).is_err());

    let metrics = ShadowMetrics {
        total_tasks: 1,
        correct_tasks: 1,
        format_violations: 0,
        safety_regressions: 0,
        accuracy_bps: 10_000,
        brier_score_ppm: 0,
        ece_bps: 0,
    };
    let metrics_extra = format!(
        "{},\"extra\":0}}",
        serde_json::to_string(&metrics)
            .unwrap()
            .strip_suffix('}')
            .unwrap()
    );
    assert!(decode_strict_f01_json::<ShadowMetrics>(metrics_extra.as_bytes()).is_err());

    let run_input = ShadowRunInput {
        baseline_ref: base_ev_ref,
        candidate_ref: cand_ev_ref,
        rollback_ref: rb_ref,
        baseline_traces: vec![],
        candidate_traces: vec![],
        min_accuracy_gain_bps: 0,
        max_ece_regression_bps: 0,
    };
    let run_input_extra = format!(
        "{},\"extra\":0}}",
        serde_json::to_string(&run_input)
            .unwrap()
            .strip_suffix('}')
            .unwrap()
    );
    assert!(decode_strict_f01_json::<ShadowRunInput>(run_input_extra.as_bytes()).is_err());

    let report_extra = format!(
        "{},\"extra\":0}}",
        valid_report_json.strip_suffix('}').unwrap()
    );
    assert!(decode_strict_f01_json::<ShadowRunReport>(report_extra.as_bytes()).is_err());
}
