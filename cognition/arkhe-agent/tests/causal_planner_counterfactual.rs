use arkhe_agent::{
    CounterfactualIntervention, Planner, PlanningError, PlanningTask, TopologicalDagPlanner,
};
use arkhe_cognition_sdk::{
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    Digest32,
};
use arkhe_metacognition::TauEpistemicStatus;
use std::collections::BTreeSet;

fn episodio_intent(
    parameters_digest: Digest32,
    context_refs: Vec<Digest32>,
    seed_byte: u8,
) -> WorkIntent {
    WorkIntent {
        requested_by: "causal-planner-counterfactual-test".into(),
        intent_type: WorkIntentType::Publish,
        target: Digest32([seed_byte; 32]),
        parameters_digest,
        context: vec![],
        context_refs,
        request_identity: RequestIdentity(Digest32([seed_byte.wrapping_add(1); 32])),
        claimed_created_at: 1_700_000_000 + i64::from(seed_byte),
    }
}

#[test]
fn counterfactual_intervention_preserves_structural_invariants_across_episodes() {
    let planner = TopologicalDagPlanner;

    // Episódio 1: pipeline causal linear com nó protegido ao final.
    let ep1_intent = episodio_intent(Digest32([0x11; 32]), vec![], 1);
    let ep1_task = PlanningTask {
        task_id: "episodio-1-extracao-causal".into(),
        nodes: vec![
            "ingest".into(),
            "normalize".into(),
            "feature_extract".into(),
            "score".into(),
            "audit_gate".into(),
        ],
        dependencies: vec![
            ("ingest".into(), "normalize".into()),
            ("normalize".into(), "feature_extract".into()),
            ("feature_extract".into(), "score".into()),
            ("score".into(), "audit_gate".into()),
        ],
        protected_nodes: BTreeSet::from(["audit_gate".into()]),
    };

    let (ep1_base_plan, _) = planner
        .plan_task(&ep1_intent, &ep1_task)
        .expect("plano factual do episódio 1 deve ser válido");
    let ep1_base_actions: Vec<&str> = ep1_base_plan
        .steps
        .iter()
        .map(|s| s.action.as_str())
        .collect();
    assert_eq!(
        ep1_base_actions,
        vec![
            "ingest",
            "normalize",
            "feature_extract",
            "score",
            "audit_gate"
        ]
    );

    // Intervenção do(feature_extract) removendo a dependência causal de `normalize`.
    let ep1_intervention = CounterfactualIntervention {
        do_node: "feature_extract".into(),
        override_dependencies: vec![],
    };
    let (ep1_cf_plan, ep1_cf_record, ep1_report) = planner
        .evaluate_counterfactual(&ep1_intent, &ep1_task, &ep1_intervention)
        .expect("intervenção contrafactual válida no episódio 1 deve suceder");

    // Invariantes estruturais, disciplina τ (DERIVADO) e ADR-001 (proposta apenas).
    assert_eq!(ep1_report.task_id, ep1_task.task_id);
    assert_eq!(ep1_report.do_node, "feature_extract");
    assert_eq!(ep1_report.baseline_plan_digest, ep1_base_plan.plan_digest);
    assert_eq!(
        ep1_report.counterfactual_plan_digest,
        ep1_cf_plan.plan_digest
    );
    assert_ne!(
        ep1_report.baseline_plan_digest, ep1_report.counterfactual_plan_digest,
        "a cirurgia de grafo do(X) deve alterar o digest do plano contrafactual"
    );
    assert_eq!(
        ep1_report.unaffected_ancestors,
        vec!["ingest".to_string(), "normalize".to_string()]
    );
    assert!(ep1_report.unaffected_order_preserved);
    assert!(ep1_report.protected_invariants_preserved);
    assert_eq!(
        ep1_report.tau_status,
        TauEpistemicStatus::DerivadoSimulacaoEmMemoria
    );
    assert_eq!(ep1_report.tau_label, "DERIVADO");

    // Verifica que os ancestrais não afetados preservam ordem relativa no plano contrafactual.
    let ep1_cf_actions: Vec<&str> = ep1_cf_plan
        .steps
        .iter()
        .map(|s| s.action.as_str())
        .collect();
    let idx_ingest = ep1_cf_actions
        .iter()
        .position(|&a| a == "ingest")
        .expect("ingest presente");
    let idx_normalize = ep1_cf_actions
        .iter()
        .position(|&a| a == "normalize")
        .expect("normalize presente");
    assert!(
        idx_ingest < idx_normalize,
        "ancestrais não afetados devem preservar ordem causal (ingest < normalize)"
    );
    assert!(
        ep1_cf_plan
            .steps
            .iter()
            .any(|s| s.action == "audit_gate" && s.protected),
        "nó protegido deve permanecer marcado como protected=true no plano contrafactual"
    );

    // ADR-001: registro de execução afirma proposta sem autoridade e referencia o baseline.
    assert_eq!(ep1_cf_record.input_digest, ep1_intent.digest());
    assert_eq!(ep1_cf_record.output_digest, ep1_cf_plan.plan_digest);
    assert!(ep1_cf_record
        .evidence_refs
        .contains(&ep1_base_plan.plan_digest));
    let ep1_note = ep1_cf_record
        .uncertainty_note
        .as_deref()
        .expect("uncertainty_note obrigatório por ADR-001");
    assert!(ep1_note.contains("not authorization"));
    assert!(ep1_note.contains("DERIVADO"));

    // Episódio 2 encadeado ao digest do Episódio 1.
    let ep2_intent = episodio_intent(
        ep1_cf_plan.plan_digest,
        vec![ep1_base_plan.plan_digest, ep1_cf_plan.plan_digest],
        2,
    );
    let ep2_task = PlanningTask {
        task_id: "episodio-2-consistencia-encadeada".into(),
        nodes: vec![
            "ep1_anchor".into(),
            "reconcile".into(),
            "forecast".into(),
            "dispatch".into(),
        ],
        dependencies: vec![
            ("ep1_anchor".into(), "reconcile".into()),
            ("reconcile".into(), "forecast".into()),
            ("forecast".into(), "dispatch".into()),
        ],
        protected_nodes: BTreeSet::from(["dispatch".into()]),
    };

    // Intervenção do(forecast) fixando dependência causal diretamente em `ep1_anchor`.
    let ep2_intervention = CounterfactualIntervention {
        do_node: "forecast".into(),
        override_dependencies: vec!["ep1_anchor".into()],
    };
    let (ep2_cf_plan, ep2_cf_record, ep2_report) = planner
        .evaluate_counterfactual(&ep2_intent, &ep2_task, &ep2_intervention)
        .expect("intervenção contrafactual válida no episódio 2 deve suceder");

    assert_eq!(ep2_cf_record.input_digest, ep2_intent.digest());
    assert_eq!(ep2_cf_record.output_digest, ep2_cf_plan.plan_digest);
    assert_eq!(
        ep2_report.unaffected_ancestors,
        vec!["ep1_anchor".to_string(), "reconcile".to_string()]
    );
    assert!(ep2_report.unaffected_order_preserved);
    assert!(ep2_report.protected_invariants_preserved);
    assert_eq!(
        ep2_report.tau_status,
        TauEpistemicStatus::DerivadoSimulacaoEmMemoria
    );
    assert_eq!(ep2_report.tau_label, "DERIVADO");

    // Determinismo entre execuções repetidas da cadeia de episódios.
    let (ep2_cf_plan_repeat, _, ep2_report_repeat) = planner
        .evaluate_counterfactual(&ep2_intent, &ep2_task, &ep2_intervention)
        .expect("execução repetida deve ser determinística");
    assert_eq!(ep2_cf_plan.plan_digest, ep2_cf_plan_repeat.plan_digest);
    assert_eq!(ep2_report, ep2_report_repeat);

    // Fail-closed 1: intervenção que introduz ciclo indireto (`forecast -> reconcile -> forecast`).
    let cyclic_intervention = CounterfactualIntervention {
        do_node: "reconcile".into(),
        override_dependencies: vec!["forecast".into()],
    };
    assert_eq!(
        planner
            .evaluate_counterfactual(&ep2_intent, &ep2_task, &cyclic_intervention)
            .unwrap_err(),
        PlanningError::CycleDetected
    );

    // Fail-closed 2: autoloop (`do(reconcile)` dependendo de si mesmo).
    let self_loop_intervention = CounterfactualIntervention {
        do_node: "reconcile".into(),
        override_dependencies: vec!["reconcile".into()],
    };
    assert_eq!(
        planner
            .evaluate_counterfactual(&ep2_intent, &ep2_task, &self_loop_intervention)
            .unwrap_err(),
        PlanningError::CycleDetected
    );

    // Fail-closed 3: intervenção direta sobre nó em `protected_nodes` (`dispatch`).
    let protected_target_intervention = CounterfactualIntervention {
        do_node: "dispatch".into(),
        override_dependencies: vec!["ep1_anchor".into()],
    };
    assert_eq!(
        planner
            .evaluate_counterfactual(&ep2_intent, &ep2_task, &protected_target_intervention)
            .unwrap_err(),
        PlanningError::ProtectedNodeViolation("dispatch".into())
    );

    // Fail-closed 4: intervenção que tenta remover pré-requisito protegido de um nó dependente.
    let guarded_task = PlanningTask {
        task_id: "episodio-2-prereq-protegido".into(),
        nodes: vec!["prepare".into(), "safety_gate".into(), "execute".into()],
        dependencies: vec![
            ("prepare".into(), "safety_gate".into()),
            ("safety_gate".into(), "execute".into()),
        ],
        protected_nodes: BTreeSet::from(["safety_gate".into()]),
    };
    let bypass_protected_prereq = CounterfactualIntervention {
        do_node: "execute".into(),
        override_dependencies: vec!["prepare".into()],
    };
    assert_eq!(
        planner
            .evaluate_counterfactual(&ep2_intent, &guarded_task, &bypass_protected_prereq)
            .unwrap_err(),
        PlanningError::ProtectedNodeViolation("safety_gate".into())
    );

    // Fail-closed 5: nó desconhecido em `do_node` ou `override_dependencies`.
    let unknown_target = CounterfactualIntervention {
        do_node: "inexistente".into(),
        override_dependencies: vec![],
    };
    assert_eq!(
        planner
            .evaluate_counterfactual(&ep2_intent, &ep2_task, &unknown_target)
            .unwrap_err(),
        PlanningError::UnknownDependencyNode("inexistente".into())
    );
}
