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
fn python_bridge_proposals_enforce_containment_gate_and_safe_fallbacks() {
    use arkhe_cognition_bridge::{BridgeConfig, PythonCognitionBridge, TelemetryInput};
    use arkhe_runtime::Runtime;
    use std::path::PathBuf;
    use std::time::Duration;

    let intent = intent();
    let policy = PolicyBinding {
        policy_id: "bridge-conformance".into(),
        version: 1,
        policy_digest: Digest32::ZERO,
    };
    let nominal = TelemetryInput {
        cpu_usage: 35.0,
        network_latency: 25.0,
        active_connections: 150.0,
        memory_usage: 45.0,
        external_goal: None,
    };

    // 1. Live Python worker produces a valid proposal bound to WorkIntent,
    //    and ContainmentGate still rejects unadmitted/denied/halted execution.
    let bridge = PythonCognitionBridge::new(BridgeConfig::default());
    let runtime_allow = Runtime {
        gate: ContainmentGate::new(Resolver(PolicyVerdict::Allow)),
    };
    let eval = runtime_allow.evaluate_cognitive_proposal(&bridge, &intent, &nominal, &policy);
    assert!(!eval.proposal.fallback_used);
    assert_eq!(eval.proposal.anchor, "NOMINAL_ACTIVE");
    assert_eq!(eval.record.input_digest, intent.digest());
    assert_eq!(eval.record.output_digest, eval.proposal.proposal_digest);
    assert!(matches!(
        eval.decision,
        AuthorizationDecision::Reject { reason }
            if reason == "integration requires admitted evidence lookup"
    ));

    let runtime_denied = Runtime {
        gate: ContainmentGate::new(Resolver(PolicyVerdict::Deny("policy denied".into()))),
    };
    let denied_eval =
        runtime_denied.evaluate_cognitive_proposal(&bridge, &intent, &nominal, &policy);
    assert!(matches!(
        denied_eval.decision,
        AuthorizationDecision::Reject { .. }
    ));

    let runtime_halted = Runtime {
        gate: ContainmentGate::new_halted(Resolver(PolicyVerdict::Allow)),
    };
    let halted_eval =
        runtime_halted.evaluate_cognitive_proposal(&bridge, &intent, &nominal, &policy);
    assert!(matches!(
        halted_eval.decision,
        AuthorizationDecision::Reject { .. }
    ));

    // 2. Tampered/invalid bridge record is rejected by ContainmentGate.
    let mut tampered = eval.record.clone();
    tampered.input_digest = Digest32::blake3(b"tampered", b"intent");
    assert!(matches!(
        runtime_allow.authorize_proposed_work(&intent, &tampered, &policy),
        AuthorizationDecision::Reject { .. }
    ));

    // 3. Bridge failures (missing binary / timeout) trigger deterministic safe Rust fallbacks
    //    and still route through ContainmentGate.
    let mut broken_cfg = BridgeConfig::default();
    broken_cfg.python_bin = PathBuf::from("/nonexistent/python3-bridge");
    broken_cfg.wall_timeout = Duration::from_millis(100);
    let broken_bridge = PythonCognitionBridge::new(broken_cfg);
    let critical = TelemetryInput {
        cpu_usage: 96.0,
        network_latency: 450.0,
        active_connections: 950.0,
        memory_usage: 89.5,
        external_goal: None,
    };
    let fallback_eval =
        runtime_allow.evaluate_cognitive_proposal(&broken_bridge, &intent, &critical, &policy);
    assert!(fallback_eval.proposal.fallback_used);
    assert_eq!(fallback_eval.proposal.action, "SHED_LIGHT_LOAD");
    assert!(matches!(
        fallback_eval.decision,
        AuthorizationDecision::Reject { .. }
    ));
}

#[tokio::test]
async fn python_bridge_async_wrapper_does_not_block_tokio_and_enforces_gate() {
    use arkhe_cognition_bridge::{BridgeConfig, PythonCognitionBridge, TelemetryInput};
    use arkhe_runtime::Runtime;

    let runtime = Runtime {
        gate: ContainmentGate::new(Resolver(PolicyVerdict::Allow)),
    };
    let eval = runtime
        .evaluate_cognitive_proposal_async(
            PythonCognitionBridge::new(BridgeConfig::default()),
            intent(),
            TelemetryInput {
                cpu_usage: 35.0,
                network_latency: 25.0,
                active_connections: 150.0,
                memory_usage: 45.0,
                external_goal: None,
            },
            PolicyBinding {
                policy_id: "bridge-async".into(),
                version: 1,
                policy_digest: Digest32::ZERO,
            },
        )
        .await;
    assert!(!eval.proposal.fallback_used);
    assert!(matches!(
        eval.decision,
        AuthorizationDecision::Reject { .. }
    ));
}
