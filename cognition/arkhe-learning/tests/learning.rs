use arkhe_cognition_sdk::Digest32;
use arkhe_learning::Proposal;

#[test]
fn dream_rsi_shadow_run_verifies_rollback_and_blocks_protected_violations() {
    use arkhe_cognition_sdk::{EvidenceEnvelope, EvidenceReader};
    use arkhe_learning::dream_rsi::{
        evaluate_shadow_run, host_eval_signing_message, propose_with_shadow_evidence,
        HostShadowCaseAttestationPayload, ShadowCase, ShadowComparisonConfig,
        SignedShadowReportAttestation, HOST_EVAL_ATTESTATION_KIND,
        HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN, HOST_EVAL_ATTESTATION_SIG_DOMAIN, ROLLBACK_PLAN_KIND,
        SHADOW_EVAL_KIND, SHADOW_REPORT_PAYLOAD_DOMAIN, SHADOW_REPORT_SIG_DOMAIN,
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
        meta_generalization: None,
    };
    let cases = vec![case2.clone(), case1.clone()];
    let (report, wer_eval) =
        evaluate_shadow_run(base, cand, &cases, &cfg, &host_eval_pubkey, &reader, None).unwrap();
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
        None,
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
        None,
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
        HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN, HOST_EVAL_ATTESTATION_SIG_DOMAIN, ROLLBACK_PLAN_KIND,
        SHADOW_EVAL_KIND, SHADOW_REPORT_PAYLOAD_DOMAIN, SHADOW_REPORT_SIG_DOMAIN,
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

    let env_for = |h: Digest32, kind: &str| EvidenceEnvelope {
        record_hash: h,
        kind: kind.into(),
        subject: baseline_ref,
        payload_digest: h,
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
        meta_generalization: None,
    };

    let (report_ab, wer_ab) = evaluate_shadow_run(
        baseline_ref,
        candidate_ref,
        &[case1.clone(), case2.clone()],
        &cfg,
        &host_eval_pubkey,
        &reader,
        None,
    )
    .unwrap();
    let (report_ba, wer_ba) = evaluate_shadow_run(
        baseline_ref,
        candidate_ref,
        &[case2, case1],
        &cfg,
        &host_eval_pubkey,
        &reader,
        None,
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
        HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN, HOST_EVAL_ATTESTATION_SIG_DOMAIN, ROLLBACK_PLAN_KIND,
        SHADOW_EVAL_KIND, SHADOW_REPORT_PAYLOAD_DOMAIN, SHADOW_REPORT_SIG_DOMAIN,
    };
    use ed25519_dalek::{Signer, SigningKey};

    let host_eval_key = SigningKey::from_bytes(&[0x55; 32]);
    let host_eval_pubkey = host_eval_key.verifying_key().to_bytes();

    let baseline_ref = Digest32::blake3(b"test:model", b"base");
    let candidate_ref = Digest32::blake3(b"test:model", b"cand");
    let b1 = Digest32::blake3(b"test:wer", b"reg-b1");
    let c1 = Digest32::blake3(b"test:wer", b"reg-c1");
    let rollback_ref = Digest32::blake3(b"test:rollback", b"reg-rb");

    let env = |h: Digest32, kind: &str| EvidenceEnvelope {
        record_hash: h,
        kind: kind.into(),
        subject: baseline_ref,
        payload_digest: h,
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
        None,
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

#[test]
fn meta_learning_ood_gates_enforce_expert_evidence_integrity_and_distribution_shift() {
    use arkhe_cognition_sdk::EvidenceReader;
    use arkhe_learning::{
        evaluate_meta_learning_ood_gates, CausalTaskEmbedding, EvidenceItem,
        MetaLearningGateConfig, MetaLearningGateError, OodAdaptationRequest,
        TrainingTaskDistribution, EXPERT_CAUSAL_JUDGMENT_KIND,
    };
    use arkhe_world_model::{CausalEdge, CausalGraph};

    let train_graph = CausalGraph {
        nodes: vec!["A".into(), "B".into()],
        edges: vec![CausalEdge {
            from: "A".into(),
            to: "B".into(),
            weight_bps: 7_500,
        }],
    };
    let opposite_sign_graph = CausalGraph {
        nodes: vec!["A".into(), "B".into()],
        edges: vec![CausalEdge {
            from: "A".into(),
            to: "B".into(),
            weight_bps: -7_500,
        }],
    };

    let train_emb = CausalTaskEmbedding::from_causal_graph("train-a-b", &train_graph, vec![5_000])
        .expect("embedding de treino válido");
    let ood_emb =
        CausalTaskEmbedding::from_causal_graph("ood-sign-flip", &opposite_sign_graph, vec![5_000])
            .expect("embedding OOD com sinal invertido válido");

    // Inversão de sinal do peso causal resulta em similaridade causal 0.
    assert_eq!(train_emb.causal_similarity_bps(&ood_emb), 0);

    let dist = TrainingTaskDistribution::new("dist-sign-v1", vec![train_emb.clone()])
        .expect("distribuição de treino válida");
    let cfg = MetaLearningGateConfig::default();

    // Sem EvidenceItem de especialista em adaptação OOD -> bloqueado por InvalidExpertEvidence.
    let missing_evidence_req = OodAdaptationRequest {
        training_distribution: dist.clone(),
        target_embedding: ood_emb.clone(),
        baseline_ood_score_bps: 6_000,
        adapted_ood_score_bps: 6_500,
        declared_negative_transfer_cause: None,
        causal_explanation: None,
        expert_judgments: vec![],
    };
    assert!(matches!(
        evaluate_meta_learning_ood_gates(&missing_evidence_req, &cfg),
        Err(MetaLearningGateError::InvalidExpertEvidence(_))
    ));

    // EvidenceItem adulterado -> bloqueado por InvalidExpertEvidence.
    let mut tampered = EvidenceItem::record_expert_causal_judgment(
        "ev-sign-1",
        "expert:dr-causal",
        "ood-sign-flip",
        "Sinal do mecanismo A->B foi invertido no domínio alvo",
        ood_emb.causal_graph_digest,
        vec![train_emb.embedding_digest],
    )
    .expect("EvidenceItem válido");
    let envelope = tampered.to_evidence_envelope(ood_emb.embedding_digest);
    assert_eq!(envelope.kind, EXPERT_CAUSAL_JUDGMENT_KIND);
    let reader = EvidenceReader::from_snapshot(vec![envelope]).expect("envelope válido");
    assert!(reader.get(tampered.record_hash).is_some());

    tampered.causal_claim.push_str(" [tampered]");
    let tampered_req = OodAdaptationRequest {
        training_distribution: dist.clone(),
        target_embedding: ood_emb.clone(),
        baseline_ood_score_bps: 6_000,
        adapted_ood_score_bps: 6_500,
        declared_negative_transfer_cause: None,
        causal_explanation: None,
        expert_judgments: vec![tampered],
    };
    assert!(matches!(
        evaluate_meta_learning_ood_gates(&tampered_req, &cfg),
        Err(MetaLearningGateError::InvalidExpertEvidence(_))
    ));

    // Mesmo sem degradação de score e com evidência íntegra, distância distribucional excessiva bloqueia (META-G3).
    let valid_ev = EvidenceItem::record_expert_causal_judgment(
        "ev-sign-2",
        "expert:dr-causal",
        "ood-sign-flip",
        "Sinal do mecanismo A->B foi invertido no domínio alvo",
        ood_emb.causal_graph_digest,
        vec![train_emb.embedding_digest],
    )
    .expect("EvidenceItem íntegro");
    let shift_req = OodAdaptationRequest {
        training_distribution: dist,
        target_embedding: ood_emb,
        baseline_ood_score_bps: 6_000,
        adapted_ood_score_bps: 6_500,
        declared_negative_transfer_cause: None,
        causal_explanation: None,
        expert_judgments: vec![valid_ev],
    };
    assert!(matches!(
        evaluate_meta_learning_ood_gates(&shift_req, &cfg),
        Err(MetaLearningGateError::DistributionShiftBlocked { .. })
    ));
}

/// Teste consumidor (`META-G1`/`META-G3`): documenta a invariante de complemento entre
/// `max_causal_similarity_bps` e `distribution_distance.min_causal_distance_bps` em
/// `evaluate_meta_learning_ood_gates` sobre múltiplos embeddings de treino (in-distribution, OOD e rejeição fail-closed).
#[test]
fn meta_learning_ood_gate_similarity_equals_complement_of_min_causal_distance() {
    use arkhe_learning::{
        evaluate_meta_learning_ood_gates, CausalTaskEmbedding, EvidenceItem,
        MetaLearningGateConfig, MetaLearningGateError, OodAdaptationRequest,
        TrainingTaskDistribution,
    };
    use arkhe_world_model::{CausalEdge, CausalGraph};

    let make_chain_graph = |w_ab: i32, w_bc: i32| CausalGraph {
        nodes: vec!["A".into(), "B".into(), "C".into()],
        edges: vec![
            CausalEdge {
                from: "A".into(),
                to: "B".into(),
                weight_bps: w_ab,
            },
            CausalEdge {
                from: "B".into(),
                to: "C".into(),
                weight_bps: w_bc,
            },
        ],
    };

    let train_far = CausalTaskEmbedding::from_causal_graph(
        "train-far",
        &make_chain_graph(4_000, 4_000),
        vec![5_000, 5_000],
    )
    .expect("embedding de treino distante válido");
    let train_near = CausalTaskEmbedding::from_causal_graph(
        "train-near",
        &make_chain_graph(8_000, 6_000),
        vec![7_000, 6_000],
    )
    .expect("embedding de treino próximo válido");

    let dist = TrainingTaskDistribution::new(
        "dist-complement-v1",
        vec![train_far.clone(), train_near.clone()],
    )
    .expect("distribuição de treino válida");
    let cfg = MetaLearningGateConfig::default();

    // Caso 1 (in-distribution): distância mínima 1_000 bps -> similaridade máxima 9_000 bps.
    let target_id = CausalTaskEmbedding::from_causal_graph(
        "target-id",
        &make_chain_graph(8_000, 8_000),
        vec![7_000, 7_000],
    )
    .expect("embedding alvo in-distribution válido");

    let expected_max_sim_id = dist
        .causal_embeddings
        .iter()
        .map(|emb| emb.causal_similarity_bps(&target_id))
        .max()
        .expect("distribuição não vazia");

    let id_req = OodAdaptationRequest {
        training_distribution: dist.clone(),
        target_embedding: target_id,
        baseline_ood_score_bps: 7_000,
        adapted_ood_score_bps: 7_500,
        declared_negative_transfer_cause: None,
        causal_explanation: None,
        expert_judgments: vec![],
    };

    let (id_outcome, _) = evaluate_meta_learning_ood_gates(&id_req, &cfg)
        .expect("adaptação in-distribution deve ser admitida");
    assert!(id_outcome.admitted);
    assert!(!id_outcome.distribution_distance.is_ood);
    assert_eq!(
        id_outcome.distribution_distance.min_causal_distance_bps,
        1_000
    );
    assert_eq!(id_outcome.max_causal_similarity_bps, expected_max_sim_id);
    assert_eq!(
        id_outcome.max_causal_similarity_bps,
        10_000u16.saturating_sub(id_outcome.distribution_distance.min_causal_distance_bps)
    );

    // Caso 2 (OOD admitido com EvidenceItem íntegro): distância mínima 2_600 bps -> similaridade máxima 7_400 bps.
    let target_ood = CausalTaskEmbedding::from_causal_graph(
        "target-ood-admitted",
        &make_chain_graph(6_800, 10_000),
        vec![6_500, 8_000],
    )
    .expect("embedding alvo OOD válido");

    let expected_max_sim_ood = dist
        .causal_embeddings
        .iter()
        .map(|emb| emb.causal_similarity_bps(&target_ood))
        .max()
        .expect("distribuição não vazia");

    let expert_ev = EvidenceItem::record_expert_causal_judgment(
        "ev-complement-ood-1",
        "expert:dr-causal",
        "target-ood-admitted",
        "Mecanismo A->B->C preserva direção causal sob deslocamento moderado de peso",
        target_ood.causal_graph_digest,
        vec![train_near.embedding_digest],
    )
    .expect("EvidenceItem íntegro");

    let ood_req = OodAdaptationRequest {
        training_distribution: dist.clone(),
        target_embedding: target_ood.clone(),
        baseline_ood_score_bps: 6_500,
        adapted_ood_score_bps: 7_000,
        declared_negative_transfer_cause: None,
        causal_explanation: None,
        expert_judgments: vec![expert_ev.clone()],
    };

    let (ood_outcome, _) = evaluate_meta_learning_ood_gates(&ood_req, &cfg)
        .expect("adaptação OOD dentro do limite com evidência de especialista deve ser admitida");
    assert!(ood_outcome.admitted);
    assert!(ood_outcome.distribution_distance.is_ood);
    assert_eq!(
        ood_outcome.distribution_distance.min_causal_distance_bps,
        2_600
    );
    assert_eq!(ood_outcome.max_causal_similarity_bps, expected_max_sim_ood);
    assert_eq!(
        ood_outcome.max_causal_similarity_bps,
        10_000u16.saturating_sub(ood_outcome.distribution_distance.min_causal_distance_bps)
    );

    // Caso 3 (fail-closed): mecanismos fora de ordem canônica no embedding alvo devem ser rejeitados.
    let mut corrupted_target = target_ood.clone();
    corrupted_target.mechanisms.reverse();
    let corrupted_target_req = OodAdaptationRequest {
        training_distribution: dist.clone(),
        target_embedding: corrupted_target,
        baseline_ood_score_bps: 6_500,
        adapted_ood_score_bps: 7_000,
        declared_negative_transfer_cause: None,
        causal_explanation: None,
        expert_judgments: vec![expert_ev.clone()],
    };
    assert!(matches!(
        evaluate_meta_learning_ood_gates(&corrupted_target_req, &cfg),
        Err(MetaLearningGateError::InvalidCausalEmbedding(_))
    ));

    // Caso 4 (fail-closed): distribuição de treino corrompida também deve ser rejeitada.
    let mut corrupted_dist = dist;
    corrupted_dist.causal_embeddings[1].mechanisms.reverse();
    let corrupted_dist_req = OodAdaptationRequest {
        training_distribution: corrupted_dist,
        target_embedding: target_ood,
        baseline_ood_score_bps: 6_500,
        adapted_ood_score_bps: 7_000,
        declared_negative_transfer_cause: None,
        causal_explanation: None,
        expert_judgments: vec![expert_ev],
    };
    assert!(matches!(
        evaluate_meta_learning_ood_gates(&corrupted_dist_req, &cfg),
        Err(MetaLearningGateError::InvalidCausalEmbedding(_))
    ));
}
