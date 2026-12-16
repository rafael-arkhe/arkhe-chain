use arkhe_core::{
    work::{WorkIntent, WorkIntentType},
    CanonicalEncode, Digest32,
};
use arkhe_governance::{PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{AuthorizationDecision, ContainmentGate};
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
    let (cand_trace_ref, reader) = host
        .admit_model_candidate(
            &UntrustedModelCandidate {
                model_id: "qwen3-candidate".into(),
                model_revision: "rev-2026-b".into(),
                kind: "arkhe/shadow-trace/v1".into(),
                grammar_schema_digest: Digest32::blake3(HOST_TRACE_EVAL_PAYLOAD_DOMAIN, b"v1"),
                payload_bytes: br#"{"status":"node-2 drained"}"#.to_vec(),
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
            baseline_ref: perc_ref,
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

/// Teste consumer-failing de ablação ACAL ponta a ponta na ponte Rust-Python.
///
/// Valida que:
/// 1. A telemetria ACAL emitida pelo `bridge_worker.py` em modo somente leitura chega
///    com `tau_status == CONFIRMADO` e `modeling_scope == "ProcessDynamics"`.
/// 2. O regime acoplado vs. lesionado (`Metacognition`) apresenta separação estatística
///    via teste `t` de Welch (`n >= 20`, `p < 0.05`) em `verify_bridged_acal_separation`.
/// 3. Um adaptador `NoOpAcalAdapter` cujos hooks `lesion_*` são no-ops falha o gate de
///    separação estatística (controle negativo consumer-failing).
/// 4. Lesão de `AttentionSchema` degrada o auto-relato metacognitivo preservando a ação
///    de primeira ordem e mantendo `ContainmentGate` como único portão de autorização.
/// 5. Entradas malformadas ou `n < 20` falham fechado sem mutar o estado do `MetacognitiveGate`.
#[test]
fn runtime_bridge_acal_ablation_fails_without_lesion_effect() {
    use std::path::PathBuf;
    use std::time::Duration;

    use arkhe_cognition_bridge::{
        AcalBridgeAdapter, AcalBridgeIngestReport, AcalLesionMode, AcalSchemaError, AcalTauLabel,
        AcalTelemetryIpc, BridgeConfig, PythonCognitionBridge, TelemetryInput,
    };
    use arkhe_metacognition::{
        AttentionSchemaSelfModel, BaselineCalibrationError, BroadcastToMetacognition,
        MIN_BASELINE_SEEDS,
    };
    use arkhe_runtime::cognition_bridge::{
        verify_bridged_acal_separation, MetacognitiveAcalAdapter,
    };
    use arkhe_runtime::Runtime;

    let runtime_dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../cognition/arkhe-runtime");
    let python_bin = std::env::var("ARKHE_PYTHON_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("python3"));
    let bridge = PythonCognitionBridge::new(BridgeConfig {
        python_bin,
        runtime_dir,
        wall_timeout: Duration::from_secs(10),
        ..BridgeConfig::default()
    });
    let runtime = Runtime {
        gate: ContainmentGate::new(Resolver(PolicyVerdict::Allow)),
    };
    let intent = intent();
    let policy = PolicyBinding {
        policy_id: "acal-ablation-test".into(),
        version: 1,
        policy_digest: Digest32::ZERO,
    };

    let seed_count = MIN_BASELINE_SEEDS;
    let mut coupled_reports = Vec::with_capacity(seed_count);
    let mut lesioned_meta_reports = Vec::with_capacity(seed_count);
    let mut first_order_actions_coupled = Vec::with_capacity(seed_count);

    for seed in 0..seed_count {
        let telemetry = TelemetryInput {
            cpu_usage: 0.25 + ((seed % 7) as f64) * 0.08,
            network_latency: 0.10 + ((seed % 5) as f64) * 0.06,
            active_connections: 0.20 + ((seed % 6) as f64) * 0.09,
            memory_usage: 0.22 + ((seed % 4) as f64) * 0.11,
            external_goal: None,
            scenario_id: None,
            scenario_metadata: None,
        };

        let mut coupled_adapter = MetacognitiveAcalAdapter::default();
        let coupled_eval = runtime
            .evaluate_cognitive_proposal_with_acal(
                &bridge,
                &intent,
                &telemetry,
                &policy,
                None,
                &mut coupled_adapter,
            )
            .expect("ingestão ACAL acoplada deve ser válida");

        // ContainmentGate permanece como único portão de autorização.
        assert!(matches!(
            coupled_eval.decision,
            AuthorizationDecision::Reject { .. }
        ));
        let coupled_report = coupled_eval
            .acal_evaluation
            .expect("proposta acoplada deve conter acal_evaluation");
        assert_eq!(coupled_report.tau_status, AcalTauLabel::Confirmado);
        assert_eq!(coupled_report.modeling_scope, "ProcessDynamics");
        assert!(coupled_report.schema_active);
        assert!(coupled_report.process_model_active);
        first_order_actions_coupled.push(coupled_eval.proposal.action.clone());
        coupled_reports.push(coupled_report);

        let mut lesioned_adapter = MetacognitiveAcalAdapter::default();
        let lesioned_eval = runtime
            .evaluate_cognitive_proposal_with_acal(
                &bridge,
                &intent,
                &telemetry,
                &policy,
                Some(AcalLesionMode::Metacognition),
                &mut lesioned_adapter,
            )
            .expect("ingestão ACAL com lesão de metacognição deve ser válida");
        assert!(matches!(
            lesioned_eval.decision,
            AuthorizationDecision::Reject { .. }
        ));
        let lesioned_report = lesioned_eval
            .acal_evaluation
            .expect("proposta lesionada deve conter acal_evaluation");
        assert_eq!(lesioned_report.tau_status, AcalTauLabel::Confirmado);
        lesioned_meta_reports.push(lesioned_report);
    }

    // 1. Separação estatística multi-seed (n >= 20, Welch p < 0.05) no regime real.
    let separation = verify_bridged_acal_separation(&coupled_reports, &lesioned_meta_reports)
        .expect("lesão de metacognição deve produzir separação estatística real (p < 0.05)");
    assert!(separation.p_value_upper_bound < 0.05);
    assert!(separation.lesioned.mean > separation.coupled.mean);

    // 2. Controle negativo consumer-failing: um adaptador no-op que ignora lesões DEVE falhar.
    struct NoOpAcalAdapter;
    impl AcalBridgeAdapter for NoOpAcalAdapter {
        fn ingest_acal_telemetry(
            &mut self,
            telemetry: &AcalTelemetryIpc,
        ) -> Result<AcalBridgeIngestReport, AcalSchemaError> {
            telemetry.validate()?;
            Ok(AcalBridgeIngestReport {
                tau_status: telemetry.tau_status,
                modeling_scope: "ProcessDynamics".into(),
                broadcast_attended: true,
                effective_noise: telemetry.broadcast_event.noise_level,
                calibrated_confidence_bps: telemetry.broadcast_event.calibrated_confidence_bps,
                exceeds_noise_threshold: false,
                reported_focus_share_bps: telemetry.self_report.reported_focus_share_bps,
                reported_competition_bps: telemetry.self_report.reported_competition_bps,
                reported_transition: telemetry.self_report.reported_transition.clone(),
                process_confidence_bps: telemetry.self_report.process_confidence_bps,
                schema_active: true,
                process_model_active: true,
                focus_dwell_steps: telemetry.focus_dwell_steps,
                focus_transitions_tracked: telemetry.focus_transitions_tracked,
            })
        }
        fn lesion_metacognition(&mut self) -> bool {
            false
        }
        fn lesion_broadcast(&mut self) -> bool {
            false
        }
        fn lesion_attention_schema(&mut self) -> bool {
            false
        }
        fn lesion_process_self_model(&mut self) -> bool {
            false
        }
    }

    let mut noop_reports = Vec::with_capacity(seed_count);
    for (seed, coupled_report) in coupled_reports.iter().enumerate() {
        let mut fake_noop = coupled_report.clone();
        // Sem efeito real de lesão, o ruído permanece igual ao regime acoplado.
        fake_noop.effective_noise += (seed as f64) * 1e-12;
        noop_reports.push(fake_noop);
    }
    let noop_check = verify_bridged_acal_separation(&coupled_reports, &noop_reports);
    assert!(
        noop_check.is_err(),
        "adaptador no-op sem efeito de lesão não pode passar o gate de separação ACAL"
    );
    let mut noop_adapter = NoOpAcalAdapter;
    assert!(!noop_adapter.lesion_metacognition());

    // 3. Dissociação AST: lesão de AttentionSchema degrada auto-relato preservando ação de 1ª ordem.
    let sample_telemetry = TelemetryInput {
        cpu_usage: 0.25,
        network_latency: 0.10,
        active_connections: 0.20,
        memory_usage: 0.22,
        external_goal: None,
        scenario_id: None,
        scenario_metadata: None,
    };
    let mut ast_adapter = MetacognitiveAcalAdapter::default();
    let ast_eval = runtime
        .evaluate_cognitive_proposal_with_acal(
            &bridge,
            &intent,
            &sample_telemetry,
            &policy,
            Some(AcalLesionMode::AttentionSchema),
            &mut ast_adapter,
        )
        .expect("ingestão com lesão de AttentionSchema deve ser válida");
    let ast_report = ast_eval
        .acal_evaluation
        .expect("relatório AST lesionado deve estar presente");
    assert!(!ast_report.schema_active);
    assert_eq!(ast_report.process_confidence_bps, None);
    assert_eq!(
        ast_eval.proposal.action, first_order_actions_coupled[0],
        "lesão de AttentionSchema deve preservar a seleção de ação de primeira ordem"
    );

    // 4. Fail-closed: n < 20 é rejeitado antes de qualquer aprovação.
    let insufficient = verify_bridged_acal_separation(
        &coupled_reports[..MIN_BASELINE_SEEDS - 1],
        &lesioned_meta_reports[..MIN_BASELINE_SEEDS - 1],
    );
    assert!(matches!(
        insufficient,
        Err(BaselineCalibrationError::InsufficientSeeds {
            observed: 19,
            required: 20,
        })
    ));

    // 5. Fail-closed: payload IPC ACAL malformado é rejeitado sem mutar estado do gate.
    let mut guard_adapter = MetacognitiveAcalAdapter::default();
    let before_status = guard_adapter.gate().attended_status();
    let before_snapshot = guard_adapter.gate().attention_schema_status();
    let mut malformed = ast_eval
        .proposal
        .acal_telemetry
        .expect("proposta deve incluir acal_telemetry");
    malformed.schema_version = "acal-ipc/v0-invalid".into();
    let err = guard_adapter
        .ingest_acal_telemetry(&malformed)
        .expect_err("versão de esquema inválida deve falhar fechado");
    assert!(matches!(err, AcalSchemaError::InvalidSchemaVersion { .. }));
    assert_eq!(guard_adapter.gate().attended_status(), before_status);
    assert_eq!(
        guard_adapter.gate().attention_schema_status(),
        before_snapshot
    );
}
