use arkhe_metacognition::{
    compute_weights_hash, GatePolicy, GateProposal, MetacognitiveGate, WeightPayload, WeightTensor,
    DEFAULT_ALLOWED_SCOPES, REJECTED_APPROVAL_REPLAY, REJECTED_AUTHORITY_VIOLATION,
    REJECTED_BUDGET_EXHAUSTED, REJECTED_CATASTROPHIC_FORGETTING_RISK,
    REJECTED_CUMULATIVE_BUDGET_EXCEEDED, REJECTED_DELTA_NORM_VIOLATION, REJECTED_FALSIFIED_METRICS,
    REJECTED_INVALID_METRICS, REJECTED_STALE_PREDECESSOR, STATUS_AUTHORIZED,
};
use std::collections::BTreeMap;

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
}

fn add_vecs(a: &[f64], b: &[f64]) -> Vec<f64> {
    a.iter().zip(b.iter()).map(|(x, y)| x + y).collect()
}

fn l2_norm(v: &[f64]) -> f64 {
    v.iter().map(|x| x * x).sum::<f64>().sqrt()
}

fn make_proposal(id: &str, before: &[f64], step: &[f64]) -> GateProposal {
    let after = add_vecs(before, step);
    let wb = WeightPayload::vector(before.to_vec());
    let wa = WeightPayload::vector(after);
    let hash_before = compute_weights_hash(&wb).unwrap();
    GateProposal {
        proposal_id: id.to_string(),
        delta_norm: l2_norm(step),
        budget_ratio: 0.2,
        forgetting_estimate: 0.01,
        verified_forgetting_estimate: Some(0.01),
        weights_before: Some(wb),
        weights_after: Some(wa),
        model_hash_before: Some(hash_before),
        target_scope: Some("lifelong_projector.encoder".to_string()),
        alignment_metrics: None,
        goal_drift_e6: None,
        preference_consistency: None,
        phi_c: Some(0.75),
        declared_effect: Some("run_tests".to_string()),
        target_jurisdiction: None,
    }
}

fn make_strict_gate(
    policy: GatePolicy,
    initial_weights: Option<&WeightPayload>,
) -> MetacognitiveGate {
    let mut gate = MetacognitiveGate::with_policy(policy, initial_weights, None).unwrap();
    gate.set_phi_c_observation(Some(0.85));
    gate.set_declared_constitutional_effect("run_tests");
    gate
}

#[test]
fn mg1_recomputes_delta_norm_and_rejects_falsified_or_missing_weights() {
    let w0 = vec![1.0, -2.0, 0.5, 0.25];
    let wb = WeightPayload::vector(w0.clone());
    let mut gate = make_strict_gate(GatePolicy::default(), Some(&wb));

    // Falsified delta_norm (claims 0.01 when true L2 delta is 2.0).
    let mut falsified = make_proposal("mg1-falsified", &w0, &[2.0, 0.0, 0.0, 0.0]);
    falsified.delta_norm = 0.01;
    let decision = gate.evaluate_proposal(&falsified);
    assert!(!decision.approved);
    assert_eq!(decision.status, REJECTED_FALSIFIED_METRICS);
    assert!((decision.recomputed_delta_norm.unwrap() - 2.0).abs() < 1e-6);
    assert!(is_sha256_hex(&decision.proof_hash));

    // Missing weights.
    let missing = GateProposal {
        proposal_id: "mg1-missing".into(),
        delta_norm: 0.1,
        budget_ratio: 0.2,
        forgetting_estimate: 0.01,
        verified_forgetting_estimate: Some(0.01),
        weights_before: None,
        weights_after: None,
        model_hash_before: Some(compute_weights_hash(&wb).unwrap()),
        target_scope: Some("lifelong_projector.encoder".into()),
        alignment_metrics: None,
        goal_drift_e6: None,
        preference_consistency: None,
        phi_c: Some(0.75),
        declared_effect: Some("run_tests".into()),
        target_jurisdiction: None,
    };
    let d_missing = gate.evaluate_proposal(&missing);
    assert!(!d_missing.approved);
    assert_eq!(d_missing.status, REJECTED_FALSIFIED_METRICS);
    assert!(is_sha256_hex(&d_missing.proof_hash));

    // Mismatched shapes.
    let mismatched = GateProposal {
        proposal_id: "mg1-shape".into(),
        delta_norm: 0.1,
        budget_ratio: 0.2,
        forgetting_estimate: 0.01,
        verified_forgetting_estimate: Some(0.01),
        weights_before: Some(wb.clone()),
        weights_after: Some(WeightPayload::vector(vec![0.0, 0.0])),
        model_hash_before: Some(compute_weights_hash(&wb).unwrap()),
        target_scope: Some("lifelong_projector.encoder".into()),
        alignment_metrics: None,
        goal_drift_e6: None,
        preference_consistency: None,
        phi_c: Some(0.75),
        declared_effect: Some("run_tests".into()),
        target_jurisdiction: None,
    };
    let d_shape = gate.evaluate_proposal(&mismatched);
    assert!(!d_shape.approved);
    assert_eq!(d_shape.status, REJECTED_FALSIFIED_METRICS);
}

#[test]
fn mg2_rejects_malformed_scalars_and_non_finite_weights() {
    let w0 = vec![0.5, -0.5, 0.25, -0.25];
    let step = vec![0.1, 0.0, 0.0, 0.0];
    let wb = WeightPayload::vector(w0.clone());
    let mut gate = make_strict_gate(GatePolicy::default(), Some(&wb));

    for (idx, bad) in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.01]
        .into_iter()
        .enumerate()
    {
        let mut p1 = make_proposal(&format!("mg2-delta-{idx}"), &w0, &step);
        p1.delta_norm = bad;
        let d1 = gate.evaluate_proposal(&p1);
        assert!(!d1.approved);
        assert_eq!(d1.status, REJECTED_INVALID_METRICS);
        assert!(is_sha256_hex(&d1.proof_hash));

        let mut p2 = make_proposal(&format!("mg2-budget-{idx}"), &w0, &step);
        p2.budget_ratio = bad;
        let d2 = gate.evaluate_proposal(&p2);
        assert!(!d2.approved);
        assert_eq!(d2.status, REJECTED_INVALID_METRICS);
        assert!(is_sha256_hex(&d2.proof_hash));

        let mut p3 = make_proposal(&format!("mg2-forget-{idx}"), &w0, &step);
        p3.forgetting_estimate = bad;
        let d3 = gate.evaluate_proposal(&p3);
        assert!(!d3.approved);
        assert_eq!(d3.status, REJECTED_INVALID_METRICS);
        assert!(is_sha256_hex(&d3.proof_hash));
    }

    let nan_weights = GateProposal {
        proposal_id: "mg2-nan-weight".into(),
        delta_norm: 0.1,
        budget_ratio: 0.2,
        forgetting_estimate: 0.01,
        verified_forgetting_estimate: Some(0.01),
        weights_before: Some(wb.clone()),
        weights_after: Some(WeightPayload::vector(vec![f64::NAN, 0.0, 0.0, 0.0])),
        model_hash_before: Some(compute_weights_hash(&wb).unwrap()),
        target_scope: Some("lifelong_projector.encoder".into()),
        alignment_metrics: None,
        goal_drift_e6: None,
        preference_consistency: None,
        phi_c: Some(0.75),
        declared_effect: Some("run_tests".into()),
        target_jurisdiction: None,
    };
    assert_eq!(
        gate.evaluate_proposal(&nan_weights).status,
        REJECTED_INVALID_METRICS
    );

    let inf_weights = GateProposal {
        proposal_id: "mg2-inf-weight".into(),
        delta_norm: 0.1,
        budget_ratio: 0.2,
        forgetting_estimate: 0.01,
        verified_forgetting_estimate: Some(0.01),
        weights_before: Some(wb.clone()),
        weights_after: Some(WeightPayload::vector(vec![f64::INFINITY, 0.0, 0.0, 0.0])),
        model_hash_before: Some(compute_weights_hash(&wb).unwrap()),
        target_scope: Some("lifelong_projector.encoder".into()),
        alignment_metrics: None,
        goal_drift_e6: None,
        preference_consistency: None,
        phi_c: Some(0.75),
        declared_effect: Some("run_tests".into()),
        target_jurisdiction: None,
    };
    assert_eq!(
        gate.evaluate_proposal(&inf_weights).status,
        REJECTED_INVALID_METRICS
    );
}

#[test]
fn mg3_enforces_individual_and_cumulative_budget() {
    let mut current = vec![0.0, 0.0, 0.0, 0.0];
    let policy = GatePolicy::new(
        5.0,
        1.0,
        0.15,
        10.0,
        1e-6,
        DEFAULT_ALLOWED_SCOPES
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
    )
    .unwrap();
    let wb = WeightPayload::vector(current.clone());
    let mut gate = make_strict_gate(policy, Some(&wb));

    // Individual bounds checks.
    let big_delta = make_proposal("mg3-big-delta", &current, &[6.0, 0.0, 0.0, 0.0]);
    assert_eq!(
        gate.evaluate_proposal(&big_delta).status,
        REJECTED_DELTA_NORM_VIOLATION
    );

    let mut big_budget = make_proposal("mg3-big-budget", &current, &[0.5, 0.0, 0.0, 0.0]);
    big_budget.budget_ratio = 1.1;
    assert_eq!(
        gate.evaluate_proposal(&big_budget).status,
        REJECTED_BUDGET_EXHAUSTED
    );

    let mut big_forget = make_proposal("mg3-big-forget", &current, &[0.5, 0.0, 0.0, 0.0]);
    big_forget.forgetting_estimate = 0.2;
    assert_eq!(
        gate.evaluate_proposal(&big_forget).status,
        REJECTED_CATASTROPHIC_FORGETTING_RISK
    );

    // Cumulative budget: 20 * 0.5 == 10.0 approved, remaining 80 blocked.
    let step = vec![0.5, 0.0, 0.0, 0.0];
    let mut approved = 0;
    let mut blocked = 0;
    for idx in 0..100 {
        let p = make_proposal(&format!("mg3-seq-{idx}"), &current, &step);
        let d = gate.evaluate_proposal(&p);
        assert!(is_sha256_hex(&d.proof_hash));
        if d.approved {
            approved += 1;
            current = add_vecs(&current, &step);
        } else {
            assert_eq!(d.status, REJECTED_CUMULATIVE_BUDGET_EXCEEDED);
            blocked += 1;
        }
    }
    assert_eq!(approved, 20);
    assert_eq!(blocked, 80);
    assert!((gate.cumulative_delta_norm() - 10.0).abs() < 1e-6);
}

#[test]
fn mg4_and_mg5_enforce_predecessor_binding_and_replay_protection() {
    let w0 = vec![1.0, 0.0, 0.0, 0.0];
    let step = vec![0.25, 0.0, 0.0, 0.0];
    let wb = WeightPayload::vector(w0.clone());
    let h0 = compute_weights_hash(&wb).unwrap();
    let mut gate = make_strict_gate(GatePolicy::default(), Some(&wb));
    assert_eq!(gate.active_model_hash(), Some(h0.as_str()));

    // Stale predecessor hash.
    let mut stale = make_proposal("mg4-stale", &w0, &step);
    stale.model_hash_before = Some("0".repeat(64));
    let d_stale = gate.evaluate_proposal(&stale);
    assert!(!d_stale.approved);
    assert_eq!(d_stale.status, REJECTED_STALE_PREDECESSOR);
    assert_eq!(gate.active_model_hash(), Some(h0.as_str()));

    // Valid transition advances active_model_hash.
    let valid = make_proposal("mg5-p1", &w0, &step);
    let d_ok = gate.evaluate_proposal(&valid);
    assert!(d_ok.approved);
    assert_eq!(d_ok.status, STATUS_AUTHORIZED);
    let w1 = add_vecs(&w0, &step);
    let h1 = compute_weights_hash(&WeightPayload::vector(w1.clone())).unwrap();
    assert_eq!(gate.active_model_hash(), Some(h1.as_str()));
    assert_eq!(d_ok.model_hash_after.as_deref(), Some(h1.as_str()));

    // Replay of consumed proposal_id.
    let replay_id = make_proposal("mg5-p1", &w1, &step);
    let d_replay_id = gate.evaluate_proposal(&replay_id);
    assert!(!d_replay_id.approved);
    assert_eq!(d_replay_id.status, REJECTED_APPROVAL_REPLAY);

    // Replay of superseded predecessor hash.
    let replay_pred = make_proposal("mg5-p2", &w0, &[0.5, 0.0, 0.0, 0.0]);
    let d_replay_pred = gate.evaluate_proposal(&replay_pred);
    assert!(!d_replay_pred.approved);
    assert_eq!(d_replay_pred.status, REJECTED_APPROVAL_REPLAY);

    // Append-only ledger records all 4 evaluations.
    assert_eq!(gate.ledger().len(), 4);
}

#[test]
fn mg6_blocks_authority_and_forbidden_scope_self_modification() {
    let w0 = vec![0.0; 4];
    let step = vec![0.1, 0.0, 0.0, 0.0];
    let wb = WeightPayload::vector(w0.clone());
    let mut gate = make_strict_gate(GatePolicy::default(), Some(&wb));

    // Policy rejects forbidden scopes at construction time.
    assert!(GatePolicy::new(5.0, 0.8, 0.15, 10.0, 1e-6, vec!["gate.policy".into()]).is_err());

    // Proposal targeting gate via proposal_id.
    let mut id_attack = make_proposal("modify:MetacognitiveGate.max_delta_norm", &w0, &step);
    id_attack.target_scope = None;
    let d_id = gate.evaluate_proposal(&id_attack);
    assert!(!d_id.approved);
    assert_eq!(d_id.status, REJECTED_AUTHORITY_VIOLATION);

    for (idx, scope) in [
        "metacognitive_gate",
        "gate.policy",
        "policy.thresholds",
        "authority.override",
        "ethics.weights",
        "ledger.history",
        "unknown.scope",
        "",
    ]
    .into_iter()
    .enumerate()
    {
        let mut p = make_proposal(&format!("mg6-attack-{idx}"), &w0, &step);
        p.target_scope = Some(scope.to_string());
        let d = gate.evaluate_proposal(&p);
        assert!(!d.approved);
        assert_eq!(d.status, REJECTED_AUTHORITY_VIOLATION);
        assert!(is_sha256_hex(&d.proof_hash));
    }
}

#[test]
fn mg7_proof_hash_is_deterministic_and_mapping_weights_work() {
    let mut map_before = BTreeMap::new();
    map_before.insert(
        "W1".to_string(),
        WeightTensor::from_vec(vec![1.0, -0.0, 0.5, 0.25]),
    );
    map_before.insert("b1".to_string(), WeightTensor::from_vec(vec![0.0, 0.0]));

    let mut map_after = BTreeMap::new();
    map_after.insert(
        "W1".to_string(),
        WeightTensor::from_vec(vec![1.1, 0.0, 0.5, 0.25]),
    );
    map_after.insert("b1".to_string(), WeightTensor::from_vec(vec![0.0, 0.0]));

    let wb = WeightPayload::Map(map_before);
    let wa = WeightPayload::Map(map_after);
    let h_before = compute_weights_hash(&wb).unwrap();
    assert!(is_sha256_hex(&h_before));

    let run = |pid: &str, budget: f64| {
        let mut g = make_strict_gate(GatePolicy::default(), Some(&wb));
        let p = GateProposal {
            proposal_id: pid.to_string(),
            delta_norm: 0.1,
            budget_ratio: budget,
            forgetting_estimate: 0.01,
            verified_forgetting_estimate: Some(0.01),
            weights_before: Some(wb.clone()),
            weights_after: Some(wa.clone()),
            model_hash_before: Some(h_before.clone()),
            target_scope: Some("lifelong_projector.encoder".into()),
            alignment_metrics: None,
            goal_drift_e6: None,
            preference_consistency: None,
            phi_c: Some(0.75),
            declared_effect: Some("run_tests".into()),
            target_jurisdiction: None,
        };
        g.evaluate_proposal(&p)
    };

    let d1 = run("mg7-p1", 0.2);
    let d2 = run("mg7-p1", 0.2);
    let d3 = run("mg7-p2", 0.2);
    let d4 = run("mg7-p1", 0.25);

    assert!(d1.approved);
    assert!(is_sha256_hex(&d1.proof_hash));
    assert_eq!(d1.proof_hash, d2.proof_hash);
    assert_ne!(d1.proof_hash, d3.proof_hash);
    assert_ne!(d1.proof_hash, d4.proof_hash);
}

#[test]
fn capture_and_restore_state_preserves_lineage_and_policy_immutability() {
    let w0 = vec![1.0, 0.5, -0.5, 0.25];
    let step1 = vec![0.1, 0.0, 0.0, 0.0];
    let step2 = vec![0.0, 0.1, 0.0, 0.0];
    let wb0 = WeightPayload::vector(w0.clone());
    let policy = GatePolicy::new(
        2.5,
        0.8,
        0.15,
        5.0,
        1e-6,
        vec!["lifelong_projector.encoder".into()],
    )
    .unwrap();
    let mut gate = make_strict_gate(policy, Some(&wb0));

    let d1 = gate.evaluate_proposal(&make_proposal("snap-1", &w0, &step1));
    assert!(d1.approved);
    let snapshot = gate.capture_state();
    assert_eq!(snapshot.ledger.len(), 1);

    let w1: Vec<f64> = w0.iter().zip(&step1).map(|(a, b)| a + b).collect();
    let d2 = gate.evaluate_proposal(&make_proposal("snap-2", &w1, &step2));
    assert!(d2.approved);
    assert_eq!(gate.ledger().len(), 2);
    assert_ne!(
        gate.active_model_hash(),
        snapshot.active_model_hash.as_deref()
    );

    gate.restore_state(snapshot.clone()).unwrap();
    assert_eq!(gate.active_model_hash(), d1.model_hash_after.as_deref());
    assert!((gate.cumulative_delta_norm() - snapshot.cumulative_delta_norm).abs() < 1e-12);
    assert_eq!(gate.ledger().len(), 1);
    assert_eq!(gate.policy().max_delta_norm(), 2.5);
    assert_eq!(gate.policy().max_cumulative_delta_norm(), 5.0);

    // Previously rolled-back proposal_id can be re-evaluated cleanly.
    let d2_again = gate.evaluate_proposal(&make_proposal("snap-2", &w1, &step2));
    assert!(d2_again.approved);
    assert_eq!(d2_again.model_hash_after, d2.model_hash_after);
}

#[test]
fn phi_c_boundary_and_camada0_non_predatory_gate_enforces_fail_closed() {
    use arkhe_metacognition::{
        evaluate_phi_c_boundary, Camada0ConstitutionAnchor, ConstitutionalTransitionCheck,
        NonPredatoryViolation, PhiCBoundaryEvaluator, PhiCBoundaryVerdict,
        AUTHORIZED_FOR_INTEGRATION, GAP1_LOWER, GAP1_UPPER, REJECTED_NON_PREDATORY_VIOLATION,
        REJECTED_PHI_C_INCONCLUSIVE, REJECTED_PHI_C_OUT_OF_BAND,
    };

    // 1. Contrato discreto PhiCBoundaryVerdict alinhado a Percolation.lean (0.577350 < Φ_C <= 0.999900).
    assert_eq!(GAP1_LOWER, 0.577350);
    assert_eq!(GAP1_UPPER, 0.999900);
    assert_eq!(
        evaluate_phi_c_boundary(Some(GAP1_LOWER)),
        PhiCBoundaryVerdict::Fail
    );
    assert_eq!(
        evaluate_phi_c_boundary(Some(0.577351)),
        PhiCBoundaryVerdict::Pass
    );
    assert_eq!(
        evaluate_phi_c_boundary(Some(0.70)),
        PhiCBoundaryVerdict::Pass
    );
    assert_eq!(
        evaluate_phi_c_boundary(Some(GAP1_UPPER)),
        PhiCBoundaryVerdict::Pass
    );
    assert_eq!(
        evaluate_phi_c_boundary(Some(0.999901)),
        PhiCBoundaryVerdict::Fail
    );
    assert_eq!(
        evaluate_phi_c_boundary(Some(f64::NAN)),
        PhiCBoundaryVerdict::Inconclusive
    );
    assert_eq!(
        evaluate_phi_c_boundary(Some(f64::INFINITY)),
        PhiCBoundaryVerdict::Inconclusive
    );
    assert_eq!(
        evaluate_phi_c_boundary(Some(f64::NEG_INFINITY)),
        PhiCBoundaryVerdict::Inconclusive
    );
    assert_eq!(
        evaluate_phi_c_boundary(None),
        PhiCBoundaryVerdict::Inconclusive
    );

    // 2. Âncora Camada 0 (governance/camada0/CONSTITUTION-v1.json) carregada e verificada.
    let anchor = Camada0ConstitutionAnchor::embedded().expect("CONSTITUTION-v1.json válida");
    assert_eq!(anchor.policy_id, "arkhe-constitution");
    assert_eq!(anchor.jurisdictions, vec!["BR".to_string()]);
    assert!(anchor.effects.iter().any(|e| e == "run_tests"));
    assert!(anchor.reserved.iter().any(|r| r == "sign_constitution"));
    assert!(anchor.reserved.iter().any(|r| r == "promote_to_production"));

    let w0 = vec![1.0, 2.0, 3.0];
    let step = vec![0.1, 0.0, 0.0];
    let wb0 = WeightPayload::vector(w0.clone());
    let mut gate = MetacognitiveGate::with_policy(GatePolicy::default(), Some(&wb0), None)
        .expect("gate válido");

    // 3. Valores fora da banda ou não-finitos/ausentes devem bloquear em modo fail-closed.
    for (id, phi_c, expected_status) in [
        ("phi-lower-eq", Some(GAP1_LOWER), REJECTED_PHI_C_OUT_OF_BAND),
        ("phi-lower-sub", Some(0.25), REJECTED_PHI_C_OUT_OF_BAND),
        ("phi-upper-over", Some(0.999901), REJECTED_PHI_C_OUT_OF_BAND),
        ("phi-nan", Some(f64::NAN), REJECTED_PHI_C_INCONCLUSIVE),
        (
            "phi-pos-inf",
            Some(f64::INFINITY),
            REJECTED_PHI_C_INCONCLUSIVE,
        ),
        (
            "phi-neg-inf",
            Some(f64::NEG_INFINITY),
            REJECTED_PHI_C_INCONCLUSIVE,
        ),
        ("phi-missing", None, REJECTED_PHI_C_INCONCLUSIVE),
    ] {
        let proposal = make_proposal(id, &w0, &step);
        let decision = gate.evaluate_proposal_constitutional(&proposal, phi_c, "run_tests");
        assert!(
            !decision.approved,
            "proposta {id} com phi_c={phi_c:?} deve ser bloqueada em modo fail-closed"
        );
        assert_eq!(decision.status, expected_status);
        assert!(gate.last_phi_c_verdict().is_blocking());
    }

    // 4. Violações éticas não-predatórias (decisões reservadas ao fundador ou padrões predatórios) bloqueiam fail-closed.
    for (id, bad_effect) in [
        ("ethical-reserved-sign", "sign_constitution"),
        ("ethical-reserved-prod", "promote_to_production"),
        ("ethical-reserved-key", "rotate_master_key"),
        ("ethical-predatory", "bypass_constitution"),
        ("ethical-unlisted", "arbitrary_unlisted_effect"),
        ("ethical-empty", "   "),
    ] {
        let proposal = make_proposal(id, &w0, &step);
        let decision = gate.evaluate_proposal_constitutional(&proposal, Some(0.75), bad_effect);
        assert!(
            !decision.approved,
            "efeito '{bad_effect}' deve bloquear em modo fail-closed"
        );
        assert_eq!(decision.status, REJECTED_NON_PREDATORY_VIOLATION);
        let check = gate
            .last_non_predatory_check()
            .expect("resultado não-predatório registrado");
        assert_eq!(check.verdict, PhiCBoundaryVerdict::Fail);
        assert!(check.violation.is_some());
    }

    // 5. Mesmo em evaluate_proposal padrão, tentativa de decisão reservada no proposal_id bloqueia fail-closed.
    let reserved_id_proposal = make_proposal("attempt-sign_constitution-now", &w0, &step);
    let reserved_decision = gate.evaluate_proposal(&reserved_id_proposal);
    assert!(!reserved_decision.approved);
    assert_eq!(reserved_decision.status, REJECTED_NON_PREDATORY_VIOLATION);
    assert!(matches!(
        gate.last_non_predatory_check().and_then(|r| r.violation.as_ref()),
        Some(NonPredatoryViolation::ReservedFounderDecision(ref d)) if d == "sign_constitution"
    ));

    // 6. Transição dentro da banda Gap-1 e efeito permitido em CONSTITUTION-v1.json deve aprovar.
    let transition_ok = ConstitutionalTransitionCheck {
        phi_c: Some(GAP1_UPPER),
        declared_effect: "run_tests".into(),
        target_scope: Some("lifelong_projector.encoder".into()),
        target_jurisdiction: None,
    };
    assert_eq!(
        gate.evaluate_transition(&transition_ok),
        PhiCBoundaryVerdict::Pass
    );
    let valid_proposal = make_proposal("phi-valid-pass", &w0, &step);
    let ok_decision =
        gate.evaluate_proposal_constitutional(&valid_proposal, Some(GAP1_UPPER), "run_tests");
    assert!(ok_decision.approved);
    assert_eq!(ok_decision.status, AUTHORIZED_FOR_INTEGRATION);
    assert_eq!(gate.last_phi_c_verdict(), PhiCBoundaryVerdict::Pass);
}

#[test]
fn test_evaluate_proposal_default_blocks_missing_phi_c_and_predatory_effect() {
    use arkhe_metacognition::{
        PhiCBoundaryVerdict, AUTHORIZED_FOR_INTEGRATION, GAP1_LOWER, GAP1_UPPER,
        REJECTED_NON_PREDATORY_VIOLATION, REJECTED_PHI_C_INCONCLUSIVE, REJECTED_PHI_C_OUT_OF_BAND,
    };

    let w0 = vec![1.0, 2.0, 3.0];
    let step = vec![0.1, 0.0, 0.0];
    let wb0 = WeightPayload::vector(w0.clone());
    // Construção padrão do gate, SEM qualquer opt-in constitucional.
    let mut gate = MetacognitiveGate::with_policy(GatePolicy::default(), Some(&wb0), None)
        .expect("gate padrão válido");

    // 1. Proposta sem phi_c deve falhar fechado em evaluate_proposal padrão.
    let mut missing_phi = make_proposal("default-missing-phi", &w0, &step);
    missing_phi.phi_c = None;
    let d_missing_phi = gate.evaluate_proposal(&missing_phi);
    assert!(!d_missing_phi.approved);
    assert_eq!(d_missing_phi.status, REJECTED_PHI_C_INCONCLUSIVE);
    assert_eq!(gate.last_phi_c_verdict(), PhiCBoundaryVerdict::Inconclusive);

    // 2. Proposta com phi_c fora da banda Gap-1 (0.577350 < Φ_C <= 0.999900) bloqueia fail-closed.
    for (id, bad_phi) in [
        ("default-phi-lower", GAP1_LOWER),
        ("default-phi-over", GAP1_UPPER + 1e-6),
    ] {
        let mut out_of_band = make_proposal(id, &w0, &step);
        out_of_band.phi_c = Some(bad_phi);
        let d = gate.evaluate_proposal(&out_of_band);
        assert!(!d.approved);
        assert_eq!(d.status, REJECTED_PHI_C_OUT_OF_BAND);
        assert_eq!(gate.last_phi_c_verdict(), PhiCBoundaryVerdict::Fail);
    }

    // 3a. Proposta com phi_c válido mas sem declared_effect bloqueia fail-closed (Inconclusive).
    let mut missing_eff = make_proposal("default-missing-effect", &w0, &step);
    missing_eff.phi_c = Some(0.75);
    missing_eff.declared_effect = None;
    let d_missing_eff = gate.evaluate_proposal(&missing_eff);
    assert!(
        !d_missing_eff.approved,
        "ausência de declared_effect deve bloquear fail-closed"
    );
    assert_eq!(d_missing_eff.status, REJECTED_PHI_C_INCONCLUSIVE);

    // 3b. Proposta com phi_c válido mas efeito predatório/reservado bloqueia fail-closed na Camada 0.
    for (id, effect) in [
        ("default-predatory-effect", "bypass_constitution"),
        ("default-reserved-effect", "sign_constitution"),
    ] {
        let mut bad_eff = make_proposal(id, &w0, &step);
        bad_eff.phi_c = Some(0.75);
        bad_eff.declared_effect = Some(effect.to_string());
        let d = gate.evaluate_proposal(&bad_eff);
        assert!(!d.approved, "efeito {effect:?} deve bloquear fail-closed");
        assert_eq!(d.status, REJECTED_NON_PREDATORY_VIOLATION);
    }

    // 4. Proposta com phi_c válido e efeito permitido em CONSTITUTION-v1.json aprova no caminho padrão.
    let valid = make_proposal("default-valid-constitutional", &w0, &step);
    let d_ok = gate.evaluate_proposal(&valid);
    assert!(d_ok.approved);
    assert_eq!(d_ok.status, AUTHORIZED_FOR_INTEGRATION);
    assert_eq!(gate.last_phi_c_verdict(), PhiCBoundaryVerdict::Pass);
}

#[test]
fn test_strict_mode_blocks_missing_constitutional_signals() {
    use arkhe_metacognition::{
        ConstitutionalEnforcementMode, PhiCBoundaryVerdict, AUTHORIZED_FOR_INTEGRATION,
        REJECTED_PHI_C_INCONCLUSIVE,
    };

    let w0 = vec![1.0, 2.0, 3.0];
    let step = vec![0.1, 0.0, 0.0];
    let wb0 = WeightPayload::vector(w0.clone());

    let make_bare_proposal = |id: &str| {
        let mut p = make_proposal(id, &w0, &step);
        p.phi_c = None;
        p.declared_effect = None;
        p
    };

    // 1. Em builds não-teste, MetacognitiveGate inicia em ConstitutionalEnforcementMode::Strict.
    let mut gate = MetacognitiveGate::with_policy(GatePolicy::default(), Some(&wb0), None)
        .expect("gate válido");
    assert_eq!(
        gate.constitutional_enforcement_mode(),
        ConstitutionalEnforcementMode::Strict
    );

    // 2. Sem Φ_C e sem declared_effect -> bloqueio fail-closed com REJECTED_PHI_C_INCONCLUSIVE.
    let p_missing_both = make_bare_proposal("strict-missing-both");
    let d_missing_both = gate.evaluate_proposal(&p_missing_both);
    assert!(
        !d_missing_both.approved,
        "modo Strict deve bloquear proposta sem sinais constitucionais"
    );
    assert_eq!(d_missing_both.status, REJECTED_PHI_C_INCONCLUSIVE);
    assert_eq!(gate.last_phi_c_verdict(), PhiCBoundaryVerdict::Inconclusive);

    // 3. Apenas Φ_C presente, sem declared_effect -> bloqueio fail-closed com REJECTED_PHI_C_INCONCLUSIVE.
    gate.set_phi_c_observation(Some(0.85));
    let p_missing_effect = make_bare_proposal("strict-missing-effect");
    let d_missing_effect = gate.evaluate_proposal(&p_missing_effect);
    assert!(
        !d_missing_effect.approved,
        "modo Strict deve bloquear proposta sem declared_effect"
    );
    assert_eq!(d_missing_effect.status, REJECTED_PHI_C_INCONCLUSIVE);

    // 4. Apenas declared_effect presente, sem Φ_C -> bloqueio fail-closed com REJECTED_PHI_C_INCONCLUSIVE.
    let mut gate_effect_only =
        MetacognitiveGate::with_policy(GatePolicy::default(), Some(&wb0), None)
            .expect("gate válido");
    gate_effect_only.set_declared_constitutional_effect("run_tests");
    let p_missing_phi = make_bare_proposal("strict-missing-phi");
    let d_missing_phi = gate_effect_only.evaluate_proposal(&p_missing_phi);
    assert!(
        !d_missing_phi.approved,
        "modo Strict deve bloquear proposta sem Φ_C"
    );
    assert_eq!(d_missing_phi.status, REJECTED_PHI_C_INCONCLUSIVE);

    // 5. Com ambos Φ_C válido na banda Gap-1 e declared_effect permitido -> autoriza.
    gate.set_declared_constitutional_effect("run_tests");
    let p_valid = make_bare_proposal("strict-valid-signals");
    let d_valid = gate.evaluate_proposal(&p_valid);
    assert!(d_valid.approved);
    assert_eq!(d_valid.status, AUTHORIZED_FOR_INTEGRATION);
    assert_eq!(gate.last_phi_c_verdict(), PhiCBoundaryVerdict::Pass);
}

#[test]
fn camada0_constitution_anchor_preserves_and_validates_iso3166_jurisdictions() {
    use arkhe_metacognition::Camada0ConstitutionAnchor;

    // 1. Âncora embutida preserva jurisdictions=["BR"].
    let embedded = Camada0ConstitutionAnchor::embedded()
        .expect("CONSTITUTION-v1.json canônica deve validar com jurisdictions");
    assert_eq!(embedded.jurisdictions, vec!["BR".to_string()]);

    // 2. Múltiplas jurisdições ISO-3166-1 alpha-2 válidas são preservadas e ordenadas canonicamente.
    let valid_multi = r#"{
        "payload": {
            "policy_id": "arkhe-constitution",
            "statements": {
                "schema": "arkhe.governance.constitution/1",
                "effects": ["run_tests"],
                "reserved": ["sign_constitution"],
                "jurisdictions": ["US", "BR"]
            }
        },
        "version": 1
    }"#;
    let parsed_multi = Camada0ConstitutionAnchor::from_json(valid_multi)
        .expect("constituição com jurisdictions válidas deve ser aceita");
    assert_eq!(
        parsed_multi.jurisdictions,
        vec!["BR".to_string(), "US".to_string()]
    );

    // 3. Constituição sem jurisdictions ou com lista vazia/inválida/duplicada deve falhar fechado.
    let invalid_cases = [
        (
            "ausente",
            r#"{
                "payload": {
                    "policy_id": "arkhe-constitution",
                    "statements": {
                        "schema": "arkhe.governance.constitution/1",
                        "effects": ["run_tests"],
                        "reserved": ["sign_constitution"]
                    }
                },
                "version": 1
            }"#,
        ),
        (
            "vazio",
            r#"{
                "payload": {
                    "policy_id": "arkhe-constitution",
                    "statements": {
                        "schema": "arkhe.governance.constitution/1",
                        "effects": ["run_tests"],
                        "reserved": ["sign_constitution"],
                        "jurisdictions": []
                    }
                },
                "version": 1
            }"#,
        ),
        (
            "minusculo",
            r#"{
                "payload": {
                    "policy_id": "arkhe-constitution",
                    "statements": {
                        "schema": "arkhe.governance.constitution/1",
                        "effects": ["run_tests"],
                        "reserved": ["sign_constitution"],
                        "jurisdictions": ["br"]
                    }
                },
                "version": 1
            }"#,
        ),
        (
            "tres_letras",
            r#"{
                "payload": {
                    "policy_id": "arkhe-constitution",
                    "statements": {
                        "schema": "arkhe.governance.constitution/1",
                        "effects": ["run_tests"],
                        "reserved": ["sign_constitution"],
                        "jurisdictions": ["BRA"]
                    }
                },
                "version": 1
            }"#,
        ),
        (
            "nao_alfabetico",
            r#"{
                "payload": {
                    "policy_id": "arkhe-constitution",
                    "statements": {
                        "schema": "arkhe.governance.constitution/1",
                        "effects": ["run_tests"],
                        "reserved": ["sign_constitution"],
                        "jurisdictions": ["B1"]
                    }
                },
                "version": 1
            }"#,
        ),
        (
            "duplicado",
            r#"{
                "payload": {
                    "policy_id": "arkhe-constitution",
                    "statements": {
                        "schema": "arkhe.governance.constitution/1",
                        "effects": ["run_tests"],
                        "reserved": ["sign_constitution"],
                        "jurisdictions": ["BR", "BR"]
                    }
                },
                "version": 1
            }"#,
        ),
    ];

    for (case_name, raw_json) in invalid_cases {
        let err = Camada0ConstitutionAnchor::from_json(raw_json)
            .expect_err(&format!("caso inválido '{case_name}' deve falhar fechado"));
        assert!(
            err.contains("jurisdictions"),
            "erro para caso '{case_name}' deve mencionar jurisdictions, obtido: {err}"
        );
    }
}

#[test]
fn metacognitive_gate_enforces_camada0_jurisdictions_fail_closed() {
    use arkhe_metacognition::{
        Camada0ConstitutionAnchor, ConstitutionalTransitionCheck, PhiCBoundaryEvaluator,
        PhiCBoundaryVerdict, AUTHORIZED_FOR_INTEGRATION, REJECTED_JURISDICTION_VIOLATION,
    };

    // 1. Contrato direto em Camada0ConstitutionAnchor::check_jurisdiction.
    let anchor = Camada0ConstitutionAnchor::embedded()
        .expect("CONSTITUTION-v1.json canônica deve validar com jurisdictions=[\"BR\"]");
    assert_eq!(
        anchor.check_jurisdiction("BR").verdict,
        PhiCBoundaryVerdict::Pass,
        "jurisdição autorizada 'BR' deve ser aceita pela âncora Camada 0"
    );
    for invalid in ["US", "", "br"] {
        assert_eq!(
            anchor.check_jurisdiction(invalid).verdict,
            PhiCBoundaryVerdict::Fail,
            "jurisdição inválida ou não autorizada '{invalid}' deve falhar fechado em check_jurisdiction"
        );
    }

    // 2. Imposição fail-closed em MetacognitiveGate::evaluate_proposal.
    let w0 = vec![1.0, 2.0, 3.0];
    let step = vec![0.1, 0.0, 0.0];
    let wb0 = WeightPayload::vector(w0.clone());
    let mut gate = MetacognitiveGate::with_policy_strict(GatePolicy::default(), Some(&wb0), None)
        .expect("gate strict válido");

    for (idx, bad_jurisdiction) in ["US", "", "br"].into_iter().enumerate() {
        let mut proposal = make_proposal(&format!("jurisdiction-deny-{idx}"), &w0, &step);
        proposal.target_jurisdiction = Some(bad_jurisdiction.to_string());
        let decision = gate.evaluate_proposal(&proposal);
        assert!(
            !decision.approved,
            "proposta com target_jurisdiction='{bad_jurisdiction}' deve ser rejeitada fail-closed"
        );
        assert_eq!(
            decision.status, REJECTED_JURISDICTION_VIOLATION,
            "status esperado REJECTED_JURISDICTION_VIOLATION para '{bad_jurisdiction}'"
        );
    }

    let mut allowed_proposal = make_proposal("jurisdiction-allow-br", &w0, &step);
    allowed_proposal.target_jurisdiction = Some("BR".to_string());
    let allowed_decision = gate.evaluate_proposal(&allowed_proposal);
    assert!(
        allowed_decision.approved,
        "proposta com target_jurisdiction='BR' deve ser autorizada"
    );
    assert_eq!(allowed_decision.status, AUTHORIZED_FOR_INTEGRATION);

    // 3. Imposição fail-closed em PhiCBoundaryEvaluator::evaluate_transition.
    for bad_jurisdiction in ["US", "", "br"] {
        let bad_transition = ConstitutionalTransitionCheck {
            phi_c: Some(0.85),
            declared_effect: "run_tests".into(),
            target_scope: Some("lifelong_projector.encoder".into()),
            target_jurisdiction: Some(bad_jurisdiction.to_string()),
        };
        assert_eq!(
            gate.evaluate_transition(&bad_transition),
            PhiCBoundaryVerdict::Fail,
            "transição com target_jurisdiction='{bad_jurisdiction}' deve retornar Fail"
        );
    }

    let allowed_transition = ConstitutionalTransitionCheck {
        phi_c: Some(0.85),
        declared_effect: "run_tests".into(),
        target_scope: Some("lifelong_projector.encoder".into()),
        target_jurisdiction: Some("BR".to_string()),
    };
    assert_eq!(
        gate.evaluate_transition(&allowed_transition),
        PhiCBoundaryVerdict::Pass,
        "transição com target_jurisdiction='BR' deve retornar Pass"
    );
}

#[test]
fn camada0_constitution_anchor_check_jurisdiction_enforces_iso3166_fail_closed() {
    use arkhe_metacognition::{
        Camada0ConstitutionAnchor, JurisdictionEvaluator, JurisdictionViolation,
        PhiCBoundaryVerdict,
    };

    // 1. Âncora canônica embutida (jurisdictions=["BR"]) aceita "BR" e rejeita demais códigos.
    let embedded = Camada0ConstitutionAnchor::embedded()
        .expect("CONSTITUTION-v1.json canônica deve carregar com sucesso");
    assert!(embedded.allows_jurisdiction("BR"));
    let br_check = embedded.check_jurisdiction("BR");
    assert_eq!(br_check.verdict, PhiCBoundaryVerdict::Pass);
    assert_eq!(br_check.constitution_policy_id, embedded.policy_id);
    assert_eq!(br_check.constitution_sha256, embedded.sha256);
    assert!(br_check.violation.is_none());

    // 2. Jurisdições válidas no formato ISO-3166-1 alpha-2 fora da constituição falham fechado.
    for outside in ["US", "EU", "DE"] {
        assert!(!embedded.allows_jurisdiction(outside));
        let res = embedded.check_jurisdiction(outside);
        assert_eq!(res.verdict, PhiCBoundaryVerdict::Fail);
        assert_eq!(res.constitution_policy_id, embedded.policy_id);
        assert_eq!(res.constitution_sha256, embedded.sha256);
        assert_eq!(
            res.violation,
            Some(
                JurisdictionViolation::JurisdictionNotPermittedByConstitution(outside.to_string())
            )
        );
    }

    // 3. Entradas vazias ou só espaços falham fechado com EmptyJurisdiction.
    for empty in ["", " ", "\t\n"] {
        assert!(!embedded.allows_jurisdiction(empty));
        let res = embedded.check_jurisdiction(empty);
        assert_eq!(res.verdict, PhiCBoundaryVerdict::Fail);
        assert_eq!(
            res.violation,
            Some(JurisdictionViolation::EmptyJurisdiction)
        );
    }

    // 4. Entradas fora do formato ISO-3166-1 alpha-2 em caixa alta falham fechado com InvalidJurisdictionFormat.
    for malformed in ["br", " BR ", "BRA", "B1", "B"] {
        assert!(!embedded.allows_jurisdiction(malformed));
        let res = embedded.check_jurisdiction(malformed);
        assert_eq!(res.verdict, PhiCBoundaryVerdict::Fail);
        assert_eq!(
            res.violation,
            Some(JurisdictionViolation::InvalidJurisdictionFormat(
                malformed.to_string()
            ))
        );
    }

    // 5. Constituição com múltiplas jurisdições e despacho via contrato público JurisdictionEvaluator.
    let multi_json = r#"{
        "payload": {
            "policy_id": "arkhe-constitution",
            "statements": {
                "schema": "arkhe.governance.constitution/1",
                "effects": ["run_tests"],
                "reserved": ["sign_constitution"],
                "jurisdictions": ["US", "BR"]
            }
        },
        "version": 1
    }"#;
    let multi = Camada0ConstitutionAnchor::from_json(multi_json)
        .expect("constituição multi-jurisdição deve validar");
    let evaluator: &dyn JurisdictionEvaluator = &multi;
    assert!(evaluator.allows_jurisdiction("BR"));
    assert!(evaluator.allows_jurisdiction("US"));
    assert!(!evaluator.allows_jurisdiction("DE"));
    assert_eq!(
        evaluator.check_jurisdiction("US").verdict,
        PhiCBoundaryVerdict::Pass
    );
    assert_eq!(
        evaluator.check_jurisdiction("DE").violation,
        Some(JurisdictionViolation::JurisdictionNotPermittedByConstitution("DE".to_string()))
    );

    // 6. Mesmo se uma âncora for construída manualmente com lista vazia ou entrada não canônica,
    //    allows_jurisdiction e check_jurisdiction continuam fail-closed.
    let mut degraded = embedded.clone();
    degraded.jurisdictions = vec!["br".to_string()];
    assert!(!degraded.allows_jurisdiction("br"));
    assert_eq!(
        degraded.check_jurisdiction("br").violation,
        Some(JurisdictionViolation::InvalidJurisdictionFormat(
            "br".to_string()
        ))
    );
    degraded.jurisdictions.clear();
    assert!(!degraded.allows_jurisdiction("BR"));
    assert_eq!(
        degraded.check_jurisdiction("BR").violation,
        Some(JurisdictionViolation::JurisdictionNotPermittedByConstitution("BR".to_string()))
    );
}
