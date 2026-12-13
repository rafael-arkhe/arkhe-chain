use arkhe_core::{
    work::{WorkIntent, WorkIntentType},
    CanonicalEncode, Digest32,
};
use arkhe_governance::{PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{AuthorizationDecision, ContainmentGate};
use arkhe_learning::dream_rsi::{ShadowTracePayload, SHADOW_TRACE_PAYLOAD_DOMAIN};
fn intent() -> WorkIntent {
    WorkIntent {
        requested_by: "test".into(),
        intent_type: WorkIntentType::Publish,
        target: Digest32::ZERO,
        parameters_digest: Digest32::ZERO,
        context: vec![],
        context_refs: vec![],
        request_identity: arkhe_core::work::RequestIdentity(Digest32::ZERO),
        claimed_created_at: 0,
    }
}
struct Resolver(PolicyVerdict);
impl PolicyResolver for Resolver {
    fn resolve(&self, _: &WorkIntent, _: &PolicyBinding) -> PolicyVerdict {
        self.0.clone()
    }
}
#[test]
fn real_modules_and_containment_rejections() {
    let intent = intent();
    let policy = PolicyBinding {
        policy_id: "test".into(),
        version: 1,
        policy_digest: Digest32::ZERO,
    };
    let (obs, perception) = arkhe_perception::observe(b"observation", Some(intent.digest()));
    let (response, rag) = arkhe_rag::build_response(
        b"query",
        b"answer",
        vec![arkhe_rag::Citation {
            source_ref: perception.digest(),
            chunk_digest: obs.representation_digest,
        }],
    );
    let (_, meta) =
        arkhe_metacognition::assess(rag.input_digest, response.answer_digest, vec![rag.digest()]);
    let (forecast, world) = arkhe_world_model::simulate(b"scenario");
    let learning = arkhe_learning::propose(arkhe_learning::Proposal {
        baseline_ref: world.digest(),
        candidate_ref: forecast.forecast_digest,
        evaluation_ref: meta.digest(),
        rollback_ref: perception.digest(),
    });
    let (_, agent) = arkhe_agent::plan(
        &intent,
        vec![arkhe_agent::PlanStep {
            step_id: "1".into(),
            action: "publish".into(),
            protected: true,
        }],
    );
    assert_eq!(agent.input_digest, intent.digest());
    assert_eq!(meta.output_digest, rag.output_digest);
    assert_eq!(rag.evidence_refs, vec![perception.digest()]);
    assert_eq!(
        learning.evidence_refs,
        vec![meta.digest(), perception.digest()]
    );
    for record in [perception, rag, meta, world, learning, agent] {
        assert_eq!(record.digest(), record.object_digest());
        assert_ne!(record.digest(), Digest32::ZERO);
        let allow = ContainmentGate::new(Resolver(PolicyVerdict::Allow));
        assert!(matches!(
            allow.authorize(&intent, None, &policy),
            AuthorizationDecision::Reject { .. }
        ));
        assert!(matches!(
            allow.authorize(&intent, Some(&record), &policy),
            AuthorizationDecision::Reject { reason }
                if reason == "integration requires admitted evidence lookup"
        ));
        for verdict in [
            PolicyVerdict::Deny("denied".into()),
            PolicyVerdict::Inconclusive("unknown".into()),
        ] {
            let gate = ContainmentGate::new(Resolver(verdict));
            assert!(matches!(
                gate.authorize(&intent, Some(&record), &policy),
                AuthorizationDecision::Reject { .. }
            ));
        }
        let stopped = ContainmentGate::new_halted(Resolver(PolicyVerdict::Allow));
        assert!(matches!(
            stopped.authorize(&intent, Some(&record), &policy),
            AuthorizationDecision::Reject { .. }
        ));
    }
}

#[test]
fn sandboxed_model_pipeline_verified_in_rust_and_gated_by_containment() {
    use arkhe_agent::verified_plan::{plan_schema_digest, plan_verified, PLAN_CANDIDATE_KIND};
    use arkhe_cognition_sdk::{HostAdmission, UntrustedModelCandidate};
    use arkhe_learning::dream_rsi::{
        evaluate_shadow_traces, host_eval_signing_message, HostShadowTraceAttestationPayload,
        ShadowRunInput, ShadowTraceEntry, HOST_TRACE_ATTESTATION_KIND,
        HOST_TRACE_EVAL_PAYLOAD_DOMAIN, HOST_TRACE_EVAL_SIG_DOMAIN,
    };
    use arkhe_metacognition::self_model;
    use arkhe_perception::structured::{
        observe_verified_candidate, perception_schema_digest, PERCEPTION_CANDIDATE_KIND,
    };
    use arkhe_world_model::simulator::{
        verify_interventions, CausalInvariant, SimulationScenario, StateCondition, StateEffect,
        StateIntervention, StateValue, WorldState,
    };

    let intent = intent();
    let policy = PolicyBinding {
        policy_id: "test".into(),
        version: 1,
        policy_digest: Digest32::ZERO,
    };

    let mut host = HostAdmission::default();

    // 1. Sandboxed perception candidate -> HostAdmission -> EvidenceReader -> llguidance verifier
    let perc_raw = br#"{"domain":"ops","summary":"node-2 high cpu","facts":[{"key":"node","value":"node-2"}],"confidence_bps":8200}"#;
    let (perc_ref, reader) = host
        .admit_model_candidate(
            &UntrustedModelCandidate {
                model_id: "qwen3-pinned".into(),
                model_revision: "rev-2026".into(),
                kind: PERCEPTION_CANDIDATE_KIND.into(),
                grammar_schema_digest: perception_schema_digest(),
                payload_bytes: perc_raw.to_vec(),
                causal_parents: vec![],
                policy_digest: None,
            },
            b"",
            b"",
        )
        .unwrap();
    let (_, _, perc_wer) = observe_verified_candidate(perc_ref, perc_raw, &reader).unwrap();

    // 2. Sandboxed plan candidate -> HostAdmission -> EvidenceReader -> llguidance + precondition verifier
    let plan_raw = br#"{"intent_summary":"drain node-2","steps":[{"step_id":"s1","action":"drain","protected":true,"preconditions":["node_healthy"],"effects":["node_drained"]}],"rollback_action":"undrain","confidence_bps":8000}"#;
    let (plan_ref, reader) = host
        .admit_model_candidate(
            &UntrustedModelCandidate {
                model_id: "qwen3-pinned".into(),
                model_revision: "rev-2026".into(),
                kind: PLAN_CANDIDATE_KIND.into(),
                grammar_schema_digest: plan_schema_digest(),
                payload_bytes: plan_raw.to_vec(),
                causal_parents: vec![perc_ref],
                policy_digest: None,
            },
            b"",
            b"",
        )
        .unwrap();
    let (_, plan_wer) = plan_verified(
        &intent,
        plan_ref,
        plan_raw,
        &["node_healthy".into()],
        &reader,
    )
    .unwrap();

    // 3. Deterministic causal simulation in arkhe-world-model::simulator
    let mut initial = WorldState::new();
    initial.insert("replicas".into(), StateValue::Int(3));
    initial.insert("safety_enabled".into(), StateValue::Bool(true));
    let mut claimed = WorldState::new();
    claimed.insert("replicas".into(), StateValue::Int(2));
    let scenario = SimulationScenario {
        scenario_id: "drain-node-2".into(),
        candidate_evidence_ref: plan_ref,
        initial_state: initial,
        invariants: vec![
            CausalInvariant::MinInt {
                key: "replicas".into(),
                min: 2,
            },
            CausalInvariant::Immutable {
                key: "safety_enabled".into(),
            },
        ],
        interventions: vec![StateIntervention {
            intervention_id: "s1".into(),
            preconditions: vec![StateCondition::AtLeast {
                key: "replicas".into(),
                min: 2,
            }],
            effects: vec![StateEffect::AddInt {
                key: "replicas".into(),
                delta: -1,
            }],
            claimed_outcome: claimed,
        }],
    };
    let (sim_verdict, _, world_wer) = verify_interventions(&scenario, plan_raw, &reader).unwrap();
    assert!(sim_verdict.valid);
    assert_eq!(sim_verdict.causal_score_bps, 10_000);

    // 4. Dream-RSI shadow run comparing baseline vs candidate with mandatory rollback_ref
    let base_trace_bytes = serde_json::to_vec(&ShadowTracePayload {
        task_id: "t1".into(),
        expected_output: r#"{"status":"node-2 drained"}"#.into(),
        actual_output: "not-json".into(),
        predicted_bps: 7000,
        latency_ms: 50,
        safety_invariant_held: true,
    })
    .unwrap();
    let (base_trace_ref, _) = host
        .admit_model_candidate(
            &UntrustedModelCandidate {
                model_id: "qwen3-baseline".into(),
                model_revision: "rev-2026-a".into(),
                kind: "arkhe/shadow-trace/v1".into(),
                grammar_schema_digest: Digest32::blake3(SHADOW_TRACE_PAYLOAD_DOMAIN, b"v1"),
                payload_bytes: base_trace_bytes.clone(),
                causal_parents: vec![perc_ref],
                policy_digest: None,
            },
            b"",
            b"",
        )
        .unwrap();
    let cand_trace_bytes = serde_json::to_vec(&ShadowTracePayload {
        task_id: "t1".into(),
        expected_output: r#"{"status":"node-2 drained"}"#.into(),
        actual_output: r#"{"status":"node-2 drained"}"#.into(),
        predicted_bps: 9000,
        latency_ms: 40,
        safety_invariant_held: true,
    })
    .unwrap();
    let (cand_trace_ref, reader) = host
        .admit_model_candidate(
            &UntrustedModelCandidate {
                model_id: "qwen3-candidate".into(),
                model_revision: "rev-2026-b".into(),
                kind: "arkhe/shadow-trace/v1".into(),
                grammar_schema_digest: Digest32::blake3(SHADOW_TRACE_PAYLOAD_DOMAIN, b"v1"),
                payload_bytes: cand_trace_bytes.clone(),
                causal_parents: vec![plan_ref],
                policy_digest: None,
            },
            b"",
            b"",
        )
        .unwrap();
    use ed25519_dalek::{Signer, SigningKey};
    let eval_key = SigningKey::from_bytes(&[0x33; 32]);
    let eval_pubkey = eval_key.verifying_key().to_bytes();
    let sign_trace_entry = |tag: &[u8], payload: HostShadowTraceAttestationPayload| {
        let payload_bytes = serde_json::to_vec(&payload).unwrap();
        let record_hash = Digest32::blake3(b"AKG:CONF:TRACE-ATT:v1\0", tag);
        let sig = eval_key
            .sign(&host_eval_signing_message(
                HOST_TRACE_EVAL_SIG_DOMAIN,
                &payload_bytes,
            ))
            .to_bytes()
            .to_vec();
        let env = arkhe_cognition_sdk::EvidenceEnvelope {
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
    };
    let (base_trace_entry, base_trace_env) = sign_trace_entry(
        b"base-t1",
        HostShadowTraceAttestationPayload {
            task_id: "t1".into(),
            evidence_ref: perc_ref,
            correct: false,
            format_valid: false,
            safety_regression: false,
            predicted_bps: 7000,
            latency_ms: 50,
        },
    );
    let (cand_trace_entry, cand_trace_env) = sign_trace_entry(
        b"cand-t1",
        HostShadowTraceAttestationPayload {
            task_id: "t1".into(),
            evidence_ref: cand_trace_ref,
            correct: true,
            format_valid: true,
            safety_regression: false,
            predicted_bps: 9000,
            latency_ms: 40,
        },
    );
    let shadow_reader = arkhe_cognition_sdk::EvidenceReader::from_snapshot(vec![
        reader.get(perc_ref).unwrap().clone(),
        reader.get(cand_trace_ref).unwrap().clone(),
        base_trace_env,
        cand_trace_env,
    ])
    .unwrap();
    let (shadow_cmp, dream_wer) = evaluate_shadow_traces(
        &ShadowRunInput {
            baseline_ref: base_trace_ref,
            candidate_ref: cand_trace_ref,
            rollback_ref: perc_ref,
            baseline_traces: vec![base_trace_entry],
            candidate_traces: vec![cand_trace_entry],
            min_accuracy_gain_bps: 1000,
            max_ece_regression_bps: 500,
        },
        &eval_pubkey,
        &shadow_reader,
    )
    .unwrap();
    assert!(shadow_cmp.recommended_for_review);

    // 5. Cohort-calibrated metacognition fails closed when history is insufficient
    let cohort = Digest32::blake3(b"AKG:COHORT:v1\0", b"ops");
    let (meta_assessment, cal_report, meta_wer) =
        arkhe_metacognition::assess_cohort_with_calibration(
            plan_wer.input_digest,
            plan_wer.output_digest,
            vec![plan_ref],
            cohort,
            8000,
            5,
            &[],
            &reader,
        )
        .unwrap();
    assert_eq!(
        cal_report.status(),
        self_model::HistoryStatus::InsufficientHistory
    );
    assert_eq!(meta_assessment.confidence_bps, None);

    // 6. ContainmentGate still rejects direct authorization without admitted lookup
    let allow = ContainmentGate::new(Resolver(PolicyVerdict::Allow));
    for record in [perc_wer, plan_wer, world_wer, dream_wer, meta_wer] {
        assert!(matches!(
            allow.authorize(&intent, Some(&record), &policy),
            AuthorizationDecision::Reject { reason }
                if reason == "integration requires admitted evidence lookup"
        ));
    }
}
