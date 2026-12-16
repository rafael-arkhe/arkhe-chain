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
#[cfg(feature = "cognition-full")]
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
            .evaluate_cognitive_proposal_with_bridged_acal(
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
            .evaluate_cognitive_proposal_with_bridged_acal(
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
        .evaluate_cognitive_proposal_with_bridged_acal(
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

#[cfg(feature = "cognition-full")]
#[test]
fn runtime_acal_coupling_fails_on_lesion_noop() {
    use arkhe_cognition_bridge::{BridgeConfig, PythonCognitionBridge, TelemetryInput};
    use arkhe_core::work::{RequestIdentity, WorkIntentType};
    use arkhe_gate::Gate as CapabilityGate;
    use arkhe_kernel::{capability_for_intent, kill_switch_model::EStopState};
    use arkhe_metacognition::{
        AccessMarker, AttendedStatus, AttentionLesionReport, AttentionLesionTarget,
        AttentionProcessObservation, AttentionSchemaSnapshot, AttentionSchemaStatus,
        BaselineCalibrationError, ControlTransition, FalsificationCriteria, LesionReport,
        LiveAcalTelemetryAdapter, LiveAstTelemetryAdapter, LiveAttentionTelemetryTrace,
        LiveBroadcastTelemetryTrace, LiveGwtHotTelemetryAdapter, LiveTelemetrySignal,
        MetacognitiveGate, NoiseThresholdBaselineReport, ProcessSelfReport, SelfModelScope,
        TauEpistemicStatus, MIN_BASELINE_SEEDS, NOISE_THRESHOLD,
    };
    use arkhe_runtime::Runtime;
    use std::path::PathBuf;

    /// Negative control whose lesion_* hooks are no-ops.
    #[derive(Default)]
    struct NoOpLiveAcalAdapter {
        seen: u64,
        last_noise: f64,
        last_focus: Option<Digest32>,
    }

    impl LiveGwtHotTelemetryAdapter for NoOpLiveAcalAdapter {
        fn ingest_live_broadcast_signal(
            &mut self,
            signal: &LiveTelemetrySignal,
        ) -> LiveBroadcastTelemetryTrace {
            self.seen = self.seen.saturating_add(1);
            self.last_noise = signal.prediction_error.abs().clamp(0.0, 0.1);
            let marker = AccessMarker {
                broadcast_id: signal.signal_id,
                attended: true,
                calibrated_confidence_bps: Some(signal.salience_bps.min(10_000)),
                effective_noise: self.last_noise,
                noise_threshold: NOISE_THRESHOLD,
                exceeds_noise_threshold: false,
            };
            LiveBroadcastTelemetryTrace {
                access_marker: Some(marker),
                attended_status: self.live_attended_status(),
                derived_noise_level: self.last_noise,
                tau_status: TauEpistemicStatus::DerivadoSimulacaoEmMemoria,
                tau_label: TauEpistemicStatus::DerivadoSimulacaoEmMemoria
                    .as_tau_label()
                    .into(),
                calibration_tau_status: TauEpistemicStatus::DerivadoSimulacaoEmMemoria,
            }
        }

        fn live_attended_status(&self) -> AttendedStatus {
            AttendedStatus {
                broadcast_active: true,
                metacognition_active: true,
                calibration_active: true,
                monitored_events: self.seen,
                access_markers_emitted: self.seen,
                last_broadcast_id: self.last_focus,
                last_effective_noise: self.last_noise,
                noise_threshold: NOISE_THRESHOLD,
                noise_amplified: false,
            }
        }

        fn verify_live_noise_separation(
            &mut self,
            coupled_samples: &[f64],
            lesioned_samples: &[f64],
            criteria: &FalsificationCriteria,
        ) -> Result<NoiseThresholdBaselineReport, BaselineCalibrationError> {
            NoiseThresholdBaselineReport::from_live_paired_samples(
                coupled_samples,
                lesioned_samples,
                criteria,
            )
        }

        fn lesion_metacognition(&mut self) -> LesionReport {
            LesionReport {
                applied: false,
                previous_active: false,
                active_now: true,
                effective_noise_after: self.last_noise,
                monitored_events: self.seen,
            }
        }

        fn lesion_broadcast(&mut self) -> LesionReport {
            LesionReport {
                applied: false,
                previous_active: false,
                active_now: true,
                effective_noise_after: self.last_noise,
                monitored_events: self.seen,
            }
        }
    }

    impl LiveAstTelemetryAdapter for NoOpLiveAcalAdapter {
        fn ingest_live_attention_observation(
            &mut self,
            observation: &AttentionProcessObservation,
        ) -> LiveAttentionTelemetryTrace {
            self.last_focus = Some(observation.attended_focus_id);
            let snapshot = AttentionSchemaSnapshot {
                step_index: observation.step_index,
                modeling_scope: SelfModelScope::ProcessDynamics,
                schema_focus_id: Some(observation.attended_focus_id),
                estimated_focus_share_bps: observation.actual_focus_share_bps,
                estimated_competition_bps: observation.actual_competition_bps,
                tracked_competitors: observation.competing_signals.len(),
                focus_dwell_steps: 1,
                focus_transitions_tracked: 0,
                estimated_transition: observation.actual_transition,
                schema_active: true,
                process_model_active: true,
            };
            let self_report = ProcessSelfReport {
                modeling_scope: SelfModelScope::ProcessDynamics,
                reported_focus_id: Some(observation.attended_focus_id),
                reported_focus_share_bps: observation.actual_focus_share_bps,
                reported_competition_bps: observation.actual_competition_bps,
                reported_transition: observation.actual_transition,
                process_confidence_bps: Some(8_500),
                schema_active: true,
                process_model_active: true,
                reported_dwell_steps: 1,
            };
            LiveAttentionTelemetryTrace {
                snapshot,
                self_report,
                status: self.live_attention_status(),
                tau_status: TauEpistemicStatus::DerivadoSimulacaoEmMemoria,
                tau_label: TauEpistemicStatus::DerivadoSimulacaoEmMemoria
                    .as_tau_label()
                    .into(),
                criteria_tau_status: TauEpistemicStatus::Hipotese,
            }
        }

        fn live_attention_status(&self) -> AttentionSchemaStatus {
            AttentionSchemaStatus {
                attention_schema_active: true,
                process_self_model_active: true,
                modeling_scope: SelfModelScope::ProcessDynamics,
                updates_processed: self.seen,
                focus_transitions_tracked: 0,
                current_dwell_steps: 1,
                tracked_focus_id: self.last_focus,
            }
        }

        fn lesion_attention_schema(&mut self) -> AttentionLesionReport {
            AttentionLesionReport {
                target: AttentionLesionTarget::AttentionSchema,
                applied: false,
                previous_active: false,
                active_now: true,
                updates_processed: self.seen,
                transitions_tracked_before_lesion: 0,
            }
        }

        fn lesion_process_self_model(&mut self) -> AttentionLesionReport {
            AttentionLesionReport {
                target: AttentionLesionTarget::ProcessSelfModel,
                applied: false,
                previous_active: false,
                active_now: true,
                updates_processed: self.seen,
                transitions_tracked_before_lesion: 0,
            }
        }
    }

    impl LiveAcalTelemetryAdapter for NoOpLiveAcalAdapter {}

    fn sample_runtime_intent() -> WorkIntent {
        WorkIntent {
            requested_by: "acal-runtime-conformance".into(),
            intent_type: WorkIntentType::DraftDocument,
            target: Digest32::blake3(b"TEST:ACAL:TARGET", b"doc-1"),
            parameters_digest: Digest32::blake3(b"TEST:ACAL:PARAMS", b"doc-1"),
            context: vec![],
            context_refs: vec![],
            request_identity: RequestIdentity::new(b"acal-runtime-test-1"),
            claimed_created_at: 1_000,
        }
    }

    fn fallback_bridge() -> PythonCognitionBridge {
        let mut cfg = BridgeConfig::default();
        cfg.python_bin = PathBuf::from("/nonexistent-python-for-deterministic-fallback");
        PythonCognitionBridge::new(cfg)
    }

    fn nominal_telemetry(cpu_usage: f64, network_latency: f64) -> TelemetryInput {
        TelemetryInput {
            cpu_usage,
            network_latency,
            active_connections: 12.0,
            memory_usage: 42.0,
            external_goal: Some("acal-runtime-verify".into()),
            ..Default::default()
        }
    }

    fn verify_runtime_acal_contract<A, F>(
        runtime: &Runtime<Resolver>,
        bridge: &PythonCognitionBridge,
        intent: &WorkIntent,
        policy: &PolicyBinding,
        mut make_adapter: F,
    ) -> Result<(), &'static str>
    where
        A: LiveAcalTelemetryAdapter,
        F: FnMut() -> A,
    {
        let telemetry = nominal_telemetry(35.0, 28.0);

        // 1. Coupled regime: AccessMarker + ProcessSelfReport + valid tau labels.
        let mut coupled = make_adapter();
        let eval_coupled = runtime.evaluate_cognitive_proposal_with_acal(
            bridge,
            intent,
            &telemetry,
            policy,
            &mut coupled,
            0,
            None,
        );
        let marker = eval_coupled
            .acal_monitoring
            .access_marker
            .as_ref()
            .ok_or("coupled runtime evaluation missing AccessMarker")?;
        if !marker.attended
            || marker.calibrated_confidence_bps.is_none()
            || eval_coupled
                .acal_monitoring
                .process_self_report
                .process_confidence_bps
                .is_none()
            || !TauEpistemicStatus::is_valid_tau_label(&eval_coupled.acal_monitoring.tau_label)
            || eval_coupled.acal_monitoring.criteria_tau_status != TauEpistemicStatus::Hipotese
        {
            return Err("coupled runtime evaluation missing ACAL calibration or valid tau label");
        }

        // 2. lesion_metacognition must apply, clear calibrated confidence, and amplify noise.
        let meta_lesion = coupled.acal_lesion_metacognition();
        if !meta_lesion.applied || meta_lesion.active_now {
            return Err("lesion_metacognition became a no-op");
        }
        let eval_meta_lesioned = runtime.evaluate_cognitive_proposal_with_acal(
            bridge,
            intent,
            &telemetry,
            policy,
            &mut coupled,
            1,
            eval_coupled
                .acal_monitoring
                .attention_snapshot
                .schema_focus_id,
        );
        let marker_lesioned = eval_meta_lesioned
            .acal_monitoring
            .access_marker
            .as_ref()
            .ok_or("meta-lesioned runtime evaluation missing AccessMarker")?;
        if marker_lesioned.calibrated_confidence_bps.is_some()
            || marker_lesioned.effective_noise <= marker.effective_noise
        {
            return Err("lesion_metacognition did not degrade calibration and amplify noise");
        }

        // 3. lesion_broadcast must apply and suppress AccessMarker emission.
        let mut bc_adapter = make_adapter();
        let bc_lesion = bc_adapter.acal_lesion_broadcast();
        if !bc_lesion.applied || bc_lesion.active_now {
            return Err("lesion_broadcast became a no-op");
        }
        let eval_bc_lesioned = runtime.evaluate_cognitive_proposal_with_acal(
            bridge,
            intent,
            &telemetry,
            policy,
            &mut bc_adapter,
            0,
            None,
        );
        if eval_bc_lesioned.acal_monitoring.access_marker.is_some() {
            return Err("lesion_broadcast did not suppress AccessMarker emission");
        }

        // 4. lesion_attention_schema must apply and collapse process confidence/transition.
        let mut ast_adapter = make_adapter();
        let ast_lesion = ast_adapter.acal_lesion_attention_schema();
        if !ast_lesion.applied || ast_lesion.active_now {
            return Err("lesion_attention_schema became a no-op");
        }
        let eval_ast_lesioned = runtime.evaluate_cognitive_proposal_with_acal(
            bridge,
            intent,
            &telemetry,
            policy,
            &mut ast_adapter,
            0,
            None,
        );
        if eval_ast_lesioned
            .acal_monitoring
            .process_self_report
            .process_confidence_bps
            .is_some()
            || eval_ast_lesioned
                .acal_monitoring
                .attention_snapshot
                .estimated_transition
                != ControlTransition::Idle
        {
            return Err("lesion_attention_schema did not collapse AST process reporting");
        }

        // 5. lesion_process_self_model must apply and downgrade modeling scope.
        let mut psm_adapter = make_adapter();
        let psm_lesion = psm_adapter.acal_lesion_process_self_model();
        if !psm_lesion.applied || psm_lesion.active_now {
            return Err("lesion_process_self_model became a no-op");
        }
        let eval_psm_lesioned = runtime.evaluate_cognitive_proposal_with_acal(
            bridge,
            intent,
            &telemetry,
            policy,
            &mut psm_adapter,
            0,
            None,
        );
        if eval_psm_lesioned
            .acal_monitoring
            .process_self_report
            .process_confidence_bps
            .is_some()
            || eval_psm_lesioned
                .acal_monitoring
                .process_self_report
                .modeling_scope
                != SelfModelScope::StaticParametersOnly
        {
            return Err("lesion_process_self_model did not downgrade modeling scope");
        }

        Ok(())
    }

    use ed25519_dalek::{Signer, SigningKey};
    use std::sync::Arc;

    struct NominalAcalTestSafetyClient {
        key: SigningKey,
    }

    impl NominalAcalTestSafetyClient {
        fn new() -> Self {
            Self {
                key: SigningKey::from_bytes(&[0x73u8; 32]),
            }
        }

        fn sign(&self, phase: &str, label: &str) -> arkhe_kernel::SignedSafetyReceipt {
            let mut r = arkhe_kernel::SignedSafetyReceipt {
                seq: 1,
                prev_hash_hex: "0".repeat(64),
                phase: phase.into(),
                monotonic_ns: 1_000_000,
                subject: label.into(),
                payload_nonce: 1,
                applied_torque_nm: 0.0,
                released_to_wbc: true,
                allowed: true,
                safety_state: arkhe_kernel::safety_client::to_protocol_estop_state(
                    EStopState::Nominal,
                ),
                watchdog_stage: "NOMINAL".into(),
                hardware_estop_active: false,
                receipt_digest_hex: String::new(),
                signature_hex: String::new(),
                verifying_key_hex: hex::encode(self.key.verifying_key().as_bytes()),
            };
            let digest = r.canonical_digest();
            let sig = self.key.sign(&digest);
            r.receipt_digest_hex = hex::encode(digest);
            r.signature_hex = hex::encode(sig.to_bytes());
            r
        }
    }

    #[async_trait::async_trait]
    impl arkhe_kernel::CapabilityChecker for NominalAcalTestSafetyClient {
        async fn check_capability(
            &self,
            _principal: &str,
            action: &str,
            _scope: &str,
            _now: u64,
        ) -> arkhe_gate::Decision {
            arkhe_gate::Decision::Allow {
                action: action.to_string(),
            }
        }
    }

    #[async_trait::async_trait]
    impl arkhe_kernel::SafetyPlaneClient for NominalAcalTestSafetyClient {
        async fn fetch_status(
            &self,
        ) -> Result<arkhe_kernel::SafetyPlaneStatus, arkhe_kernel::SafetyClientError> {
            Ok(arkhe_kernel::SafetyPlaneStatus {
                ok: true,
                code: "OK".into(),
                safety_state: EStopState::Nominal,
                watchdog_level: "HEALTHY".into(),
                watchdog_stage: Some("NOMINAL".into()),
                hardware_estop_active: false,
                sto_latched: false,
                quick_stop_latched: false,
                audit_events: 1,
                audit_healthy: true,
                external_heartbeat_fresh: true,
                external_heartbeat_ttl_remaining_secs: Some(30),
                onchain_heartbeat_fresh: true,
            })
        }

        async fn check_pre_dispatch_clamp(
            &self,
            cmd: &arkhe_kernel::PreDispatchActuatorCommand,
        ) -> Result<arkhe_kernel::PreDispatchClampResult, arkhe_kernel::SafetyClientError> {
            let receipt = self.sign("pre_dispatch_clamp", &cmd.joint_id);
            Ok(arkhe_kernel::PreDispatchClampResult {
                ok: true,
                code: "OK".into(),
                safety_state: EStopState::Nominal,
                watchdog_level: "HEALTHY".into(),
                watchdog_stage: Some("NOMINAL".into()),
                hardware_estop_active: false,
                released_to_wbc: true,
                applied_torque_nm: cmd.torque_nm,
                pre_token_clamp_applied: true,
                receipt: Some(receipt),
            })
        }

        fn verify_signed_receipt(
            &self,
            receipt: &arkhe_kernel::SignedSafetyReceipt,
        ) -> Result<(), arkhe_kernel::SafetyClientError> {
            receipt
                .verify(&self.key.verifying_key())
                .map_err(|err| arkhe_kernel::SafetyClientError::Rejected(err.to_string()))
        }

        async fn pre_dispatch(
            &self,
            _intent_digest: &str,
            action: &str,
            _principal: &str,
        ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
            Ok(self.sign("pre_dispatch", action))
        }

        async fn record_post_execution(
            &self,
            _intent_digest: &str,
            _authorization_ref: &str,
            outcome: &str,
        ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
            Ok(self.sign("post_execution", outcome))
        }

        fn pre_dispatch_blocking(
            &self,
            _intent_digest: &str,
            action: &str,
            _principal: &str,
        ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
            Ok(self.sign("pre_dispatch", action))
        }

        fn record_post_execution_blocking(
            &self,
            _intent_digest: &str,
            _authorization_ref: &str,
            outcome: &str,
        ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
            Ok(self.sign("post_execution", outcome))
        }
    }

    let intent = sample_runtime_intent();
    let policy = PolicyBinding {
        policy_id: "acal-conformance-policy".into(),
        version: 1,
        policy_digest: Digest32::blake3(b"TEST:ACAL:POLICY", b"v1"),
    };
    let bridge = fallback_bridge();
    let safety_client = Arc::new(NominalAcalTestSafetyClient::new());

    // ContainmentGate keeps sole authorization authority: reject without capability,
    // allow only with valid capability regardless of ACAL monitoring output.
    let runtime_denied = Runtime {
        gate: ContainmentGate::new(Resolver(PolicyVerdict::Allow))
            .with_safety_plane_client(safety_client.clone()),
    };
    let denied_eval = runtime_denied.evaluate_cognitive_proposal(
        &bridge,
        &intent,
        &nominal_telemetry(30.0, 20.0),
        &policy,
    );
    assert!(matches!(
        denied_eval.decision,
        AuthorizationDecision::Reject { .. }
    ));
    assert!(denied_eval.acal_monitoring.access_marker.is_some());
    assert_eq!(denied_eval.acal_monitoring.tau_label, "DERIVADO");

    let runtime_allowed = Runtime {
        gate: ContainmentGate::with_capability_gate(
            Resolver(PolicyVerdict::Allow),
            CapabilityGate {
                capabilities: vec![capability_for_intent(&intent, &policy, 2_000)],
            },
            EStopState::Nominal,
        )
        .with_safety_plane_client(safety_client),
    };
    let allowed_eval = runtime_allowed.evaluate_cognitive_proposal(
        &bridge,
        &intent,
        &nominal_telemetry(30.0, 20.0),
        &policy,
    );
    let direct_gate_decision =
        runtime_allowed
            .gate
            .authorize(&intent, Some(&allowed_eval.record), &policy);
    assert_eq!(
        format!("{:?}", allowed_eval.decision),
        format!("{:?}", direct_gate_decision),
        "ACAL monitoring must never override ContainmentGate::authorize"
    );

    // Real MetacognitiveGate passes full ACAL contract through Runtime.
    verify_runtime_acal_contract(
        &runtime_allowed,
        &bridge,
        &intent,
        &policy,
        MetacognitiveGate::default,
    )
    .expect("MetacognitiveGate wired into Runtime must satisfy ACAL ablation contract");

    // Negative control: no-op lesion_* hooks MUST fail the contract.
    assert!(
        verify_runtime_acal_contract(
            &runtime_allowed,
            &bridge,
            &intent,
            &policy,
            NoOpLiveAcalAdapter::default,
        )
        .is_err(),
        "No-op lesion_* hooks must fail the runtime ACAL coupling contract"
    );

    // Multi-seed (n = 32) live runtime telemetry verification promotes tau_status
    // from DERIVADO to CONFIRMADO only after passing Welch t-test (p < 0.05) and
    // non-overlapping margin checks fail-closed.
    let mut live_coupled = Vec::with_capacity(32);
    let mut live_lesioned = Vec::with_capacity(32);
    for seed in 0..32u64 {
        let cpu = 25.0 + ((seed % 8) as f64) * 5.0;
        let lat = 15.0 + ((seed % 5) as f64) * 20.0;
        let tel = nominal_telemetry(cpu, lat);

        let mut g_c = MetacognitiveGate::default();
        let mut g_l = MetacognitiveGate::default();
        let _ = g_l.acal_lesion_metacognition();

        let ev_c = runtime_allowed.evaluate_cognitive_proposal_with_acal(
            &bridge, &intent, &tel, &policy, &mut g_c, seed, None,
        );
        let ev_l = runtime_allowed.evaluate_cognitive_proposal_with_acal(
            &bridge, &intent, &tel, &policy, &mut g_l, seed, None,
        );
        live_coupled.push(ev_c.acal_monitoring.access_marker.unwrap().effective_noise);
        live_lesioned.push(ev_l.acal_monitoring.access_marker.unwrap().effective_noise);
    }

    let mut live_gate = MetacognitiveGate::default();
    let initial_threshold = live_gate.noise_threshold();

    // Fail-closed: n < 20 must reject without mutating threshold.
    assert!(matches!(
        live_gate.verify_live_noise_separation(
            &live_coupled[..(MIN_BASELINE_SEEDS - 1)],
            &live_lesioned[..(MIN_BASELINE_SEEDS - 1)],
            &FalsificationCriteria::default(),
        ),
        Err(BaselineCalibrationError::InsufficientSeeds { .. })
    ));
    assert_eq!(live_gate.noise_threshold(), initial_threshold);

    // Fail-closed: no-op separation (p >= 0.05) must reject without mutating threshold.
    assert!(matches!(
        live_gate.verify_live_noise_separation(
            &live_coupled,
            &live_coupled,
            &FalsificationCriteria::default(),
        ),
        Err(BaselineCalibrationError::FalsificationTriggered(_))
    ));
    assert_eq!(live_gate.noise_threshold(), initial_threshold);

    // Passing multi-seed live verification updates threshold and promotes tau to CONFIRMADO.
    let live_report = live_gate
        .verify_live_noise_separation(
            &live_coupled,
            &live_lesioned,
            &FalsificationCriteria::default(),
        )
        .expect("n=32 live runtime samples must separate coupled vs lesioned regimes");
    assert_eq!(live_report.seed_count, 32);
    assert!(live_report.p_value_upper_bound < 0.05);
    assert_eq!(
        live_report.tau_status,
        TauEpistemicStatus::ConfirmadoRuntimeVerificado
    );

    let confirmed_eval = runtime_allowed.evaluate_cognitive_proposal_with_acal(
        &bridge,
        &intent,
        &nominal_telemetry(35.0, 25.0),
        &policy,
        &mut live_gate,
        0,
        None,
    );
    assert_eq!(confirmed_eval.acal_monitoring.tau_label, "CONFIRMADO");
    assert_eq!(
        confirmed_eval.acal_monitoring.tau_status,
        TauEpistemicStatus::ConfirmadoRuntimeVerificado
    );
    assert_eq!(
        confirmed_eval.acal_monitoring.criteria_tau_status,
        TauEpistemicStatus::Hipotese
    );
}
