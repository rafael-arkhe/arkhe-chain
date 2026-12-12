use arkhe_agent::{
    budget_pco::{infer, prove},
    eval_learning::predict,
    license_pco::{propose_output, prove_license},
    plan, PlanStep,
};
use arkhe_cognition_sdk::{
    formal_proof::{LicenseInput, LicensePolicy, ProofCarryingOutput},
    output_proof::{BudgetInput, BudgetSpec, BUDGET_CHECKER, MAX_BUDGET_ITEMS},
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    worker::WorkerExecutionRecord,
    CanonicalEncode, Digest32,
};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

fn sample_intent(parameters_digest: Digest32) -> WorkIntent {
    WorkIntent {
        requested_by: "agent-test".into(),
        intent_type: WorkIntentType::Publish,
        target: Digest32([7; 32]),
        parameters_digest,
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity(Digest32([8; 32])),
        claimed_created_at: 1_700_000_000,
    }
}

#[test]
fn plan_binds_intent_and_step_order_without_claiming_authorization() {
    let intent = sample_intent(Digest32([1; 32]));
    let s1 = PlanStep {
        step_id: "s1".into(),
        action: "draft".into(),
        protected: false,
    };
    let s2 = PlanStep {
        step_id: "s2".into(),
        action: "publish".into(),
        protected: true,
    };
    let (p_ab, w_ab) = plan(&intent, vec![s1.clone(), s2.clone()]);
    let (p_ba, w_ba) = plan(&intent, vec![s2, s1]);

    assert_eq!(w_ab.input_digest, intent.digest());
    assert_eq!(w_ab.output_digest, p_ab.plan_digest);
    assert_ne!(p_ab.plan_digest, p_ba.plan_digest);
    assert_ne!(w_ab.digest(), w_ba.digest());
    assert_eq!(w_ab.digest(), w_ab.object_digest());
    assert!(w_ab
        .uncertainty_note
        .as_deref()
        .unwrap_or("")
        .contains("not authorization"));
}

#[test]
fn budget_pco_enforces_bounds_overflow_and_proposal_bindings() {
    let spec = BudgetSpec {
        version: 1,
        limit: 100,
        max_items: 4,
    };
    let input = BudgetInput {
        costs: vec![30, 20, 50],
    };
    let (output, deriv) = infer(&input, &spec).unwrap();
    assert_eq!(output.total, 100);
    assert_eq!(deriv, vec![0, 30, 50, 100]);

    // Overrun fails closed with no partial output.
    assert_eq!(
        infer(
            &BudgetInput {
                costs: vec![60, 41]
            },
            &spec
        )
        .unwrap_err(),
        "budget exceeded"
    );

    // u64 addition overflow fails closed.
    let huge_spec = BudgetSpec {
        version: 1,
        limit: u64::MAX,
        max_items: 4,
    };
    assert_eq!(
        infer(
            &BudgetInput {
                costs: vec![u64::MAX, 1]
            },
            &huge_spec
        )
        .unwrap_err(),
        "budget sum overflow"
    );

    // Unsupported version, empty costs, and max_items > MAX_BUDGET_ITEMS fail closed.
    assert!(infer(&BudgetInput { costs: vec![] }, &spec).is_err());
    assert!(infer(
        &input,
        &BudgetSpec {
            version: 2,
            limit: 100,
            max_items: 4
        }
    )
    .is_err());
    assert!(infer(
        &input,
        &BudgetSpec {
            version: 1,
            limit: 100,
            max_items: (MAX_BUDGET_ITEMS as u16) + 1
        }
    )
    .is_err());

    let intent = sample_intent(output.digest());
    let worker = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-agent".into(),
        module_version: "0.1.0".into(),
        input_digest: input.digest(),
        output_digest: output.digest(),
        evidence_refs: vec![],
        confidence_bps: None,
        uncertainty_note: None,
        execution_id: "budget-1".into(),
    };
    let policy_digest = Digest32([9; 32]);
    let proof = prove(input.clone(), &spec, policy_digest, &intent, &worker).unwrap();
    assert_eq!(proof.checker, BUDGET_CHECKER);
    assert_eq!(proof.intent_digest, intent.digest());
    assert_eq!(proof.worker_digest, worker.digest());

    // Zero policy_digest or mismatched intent parameters_digest must fail.
    assert!(prove(input.clone(), &spec, Digest32::ZERO, &intent, &worker).is_err());
    let wrong_intent = sample_intent(Digest32([0xee; 32]));
    assert!(prove(input, &spec, policy_digest, &wrong_intent, &worker).is_err());
}

#[test]
fn license_pco_and_affine_eval_learner_behave_deterministically() {
    let input = LicenseInput {
        spdx_json: r#"{"spdxVersion":"SPDX-2.3"}"#.into(),
        artifact: b"binary-bytes".to_vec(),
        sbom_signatures: vec![],
    };
    let out = propose_output(&input);
    assert!(out.compatible);
    assert_eq!(out.sbom_digest, input.sbom_digest());
    assert_eq!(out.artifact_digest, input.artifact_digest());

    let spec = LicensePolicy {
        version: 1,
        obligations: BTreeMap::new(),
        permitted_obligations: BTreeSet::new(),
        require_zk: false,
        trusted_sbom_issuers: BTreeMap::new(),
        sbom_issuer_threshold: 0,
        zk_config: None,
    };
    let intent = sample_intent(out.digest());
    let (_, worker) = plan(&intent, vec![]);
    let pco = prove_license(input, &spec, Digest32([5; 32]), &intent, &worker);
    match pco {
        ProofCarryingOutput::License(lp) => {
            assert_eq!(lp.checker, "arkhe/spdx23-obligations/v1");
            assert_eq!(lp.spec_digest, spec.digest());
            assert_eq!(lp.intent_digest, intent.digest());
            assert_eq!(lp.worker_digest, worker.digest());
        }
        _ => panic!("expected License variant"),
    }

    // Affine learner y = 3x + 2.
    assert_eq!(
        predict(&json!({ "examples": [[1, 5], [3, 11], [5, 17]], "query": 10 })),
        Some(32)
    );
    // Non-collinear third point -> None.
    assert_eq!(
        predict(&json!({ "examples": [[1, 5], [3, 11], [5, 18]], "query": 10 })),
        None
    );
    // Vertical line or non-integer slope -> None.
    assert_eq!(
        predict(&json!({ "examples": [[2, 5], [2, 9]], "query": 4 })),
        None
    );
    assert_eq!(
        predict(&json!({ "examples": [[0, 0], [2, 1]], "query": 4 })),
        None
    );
}

#[test]
fn constrained_planner_respects_preconditions_dependencies_and_protected_markers() {
    use arkhe_agent::planner::{plan_constrained, ActionSpec, PlanningProblem};
    use arkhe_agent::try_plan;
    use arkhe_cognition_sdk::{EvidenceEnvelope, EvidenceReader};

    let intent = sample_intent(Digest32([0xaa; 32]));
    let ev = EvidenceEnvelope {
        record_hash: Digest32::blake3(b"test:plan:rec", b"ctx-1"),
        kind: "arkhe/plan-context/v1".into(),
        subject: Digest32::blake3(b"test:plan:sub", b"ctx-1"),
        payload_digest: Digest32::blake3(b"test:plan:pay", b"ctx-1"),
        policy_digest: None,
        causal_parents: vec![],
    };
    let reader = EvidenceReader::from_snapshot(vec![ev.clone()]).unwrap();

    let problem = PlanningProblem {
        initial_facts: BTreeSet::from(["raw".into()]),
        goal_facts: BTreeSet::from(["published".into()]),
        actions: vec![
            ActionSpec {
                action_id: "publish".into(),
                preconditions: vec!["audited".into()],
                effects_add: vec!["published".into()],
                effects_del: vec![],
                depends_on: vec!["audit".into()],
                cost: 10,
                protected: true,
            },
            ActionSpec {
                action_id: "parse".into(),
                preconditions: vec!["raw".into()],
                effects_add: vec!["parsed".into()],
                effects_del: vec![],
                depends_on: vec![],
                cost: 2,
                protected: false,
            },
            ActionSpec {
                action_id: "audit".into(),
                preconditions: vec!["parsed".into()],
                effects_add: vec!["audited".into()],
                effects_del: vec![],
                depends_on: vec!["parse".into()],
                cost: 3,
                protected: false,
            },
        ],
        max_depth: 6,
        max_expansions: 128,
        allow_protected: true,
        evidence_refs: vec![ev.record_hash],
    };

    let (planned, summary, wer) = plan_constrained(&intent, &problem, &reader).unwrap();
    let names: Vec<&str> = planned.steps.iter().map(|s| s.action.as_str()).collect();
    assert_eq!(names, vec!["parse", "audit", "publish"]);
    assert_eq!(summary.total_cost, 15);
    assert_eq!(summary.protected_steps, 1);
    assert!(planned.steps[2].protected);
    assert_eq!(wer.evidence_refs, vec![ev.record_hash]);
    assert!(wer
        .uncertainty_note
        .as_deref()
        .unwrap_or("")
        .contains("not authorization"));

    // Disallowing protected steps fails closed when goal requires a protected step.
    let mut blocked = problem;
    blocked.allow_protected = false;
    assert!(plan_constrained(&intent, &blocked, &reader).is_err());

    // Malformed step plans (duplicate step_id or blank action) fail closed.
    let dup = PlanStep {
        step_id: "dup".into(),
        action: "noop".into(),
        protected: false,
    };
    assert!(try_plan(&intent, vec![dup.clone(), dup]).is_err());
    let (_, bad_wer) = plan(
        &intent,
        vec![PlanStep {
            step_id: "".into(),
            action: "noop".into(),
            protected: false,
        }],
    );
    assert!(bad_wer
        .uncertainty_note
        .as_deref()
        .unwrap_or("")
        .contains("rejected malformed plan"));
}

#[test]
fn topological_dag_planner_orders_dependencies_deterministically_and_rejects_cycles() {
    use arkhe_agent::{Planner, PlanningError, PlanningTask, TopologicalDagPlanner};

    let planner = TopologicalDagPlanner;
    let intent = sample_intent(Digest32([3; 32]));
    let task = PlanningTask {
        task_id: "deploy-plan".into(),
        nodes: vec![
            "publish".into(),
            "build".into(),
            "test".into(),
            "lint".into(),
        ],
        dependencies: vec![
            ("build".into(), "test".into()),
            ("build".into(), "lint".into()),
            ("test".into(), "publish".into()),
            ("lint".into(), "publish".into()),
        ],
        protected_nodes: BTreeSet::from(["publish".into()]),
    };

    let (plan_res, wer) = planner.plan_task(&intent, &task).unwrap();
    let actions: Vec<&str> = plan_res.steps.iter().map(|s| s.action.as_str()).collect();
    // Deterministic lexicographical tie-breaking: lint before test.
    assert_eq!(actions, vec!["build", "lint", "test", "publish"]);
    assert!(!plan_res.steps[0].protected);
    assert!(plan_res.steps[3].protected);
    assert_eq!(wer.input_digest, intent.digest());
    assert_eq!(wer.confidence_bps, None);

    // Cyclic dependency graph must fail closed.
    let cyclic = PlanningTask {
        task_id: "cycle".into(),
        nodes: vec!["a".into(), "b".into()],
        dependencies: vec![("a".into(), "b".into()), ("b".into(), "a".into())],
        protected_nodes: BTreeSet::new(),
    };
    assert_eq!(
        planner.plan_task(&intent, &cyclic).unwrap_err(),
        PlanningError::CycleDetected
    );
}
