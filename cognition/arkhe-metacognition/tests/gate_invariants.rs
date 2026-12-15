use arkhe_metacognition::{
    compute_weights_hash, GatePolicy, GateProposal, MetacognitiveGate, ShapedTensor, WeightPayload,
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
        weights_before: Some(wb),
        weights_after: Some(wa),
        model_hash_before: Some(hash_before),
        target_scope: Some("lifelong_projector.encoder".to_string()),
        forgetting_evidence: None,
    }
}

#[test]
fn mg1_recomputes_delta_norm_and_rejects_falsified_or_missing_weights() {
    let w0 = vec![1.0, -2.0, 0.5, 0.25];
    let wb = WeightPayload::vector(w0.clone());
    let mut gate = MetacognitiveGate::with_policy(GatePolicy::default(), Some(&wb), None).unwrap();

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
        weights_before: None,
        weights_after: None,
        model_hash_before: Some(compute_weights_hash(&wb).unwrap()),
        target_scope: Some("lifelong_projector.encoder".into()),
        forgetting_evidence: None,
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
        weights_before: Some(wb.clone()),
        weights_after: Some(WeightPayload::vector(vec![0.0, 0.0])),
        model_hash_before: Some(compute_weights_hash(&wb).unwrap()),
        target_scope: Some("lifelong_projector.encoder".into()),
        forgetting_evidence: None,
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
    let mut gate = MetacognitiveGate::with_policy(GatePolicy::default(), Some(&wb), None).unwrap();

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
        weights_before: Some(wb.clone()),
        weights_after: Some(WeightPayload::vector(vec![f64::NAN, 0.0, 0.0, 0.0])),
        model_hash_before: Some(compute_weights_hash(&wb).unwrap()),
        target_scope: Some("lifelong_projector.encoder".into()),
        forgetting_evidence: None,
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
        weights_before: Some(wb.clone()),
        weights_after: Some(WeightPayload::vector(vec![f64::INFINITY, 0.0, 0.0, 0.0])),
        model_hash_before: Some(compute_weights_hash(&wb).unwrap()),
        target_scope: Some("lifelong_projector.encoder".into()),
        forgetting_evidence: None,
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
    let mut gate = MetacognitiveGate::with_policy(policy, Some(&wb), None).unwrap();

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
    let mut gate = MetacognitiveGate::with_policy(GatePolicy::default(), Some(&wb), None).unwrap();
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
    let mut gate = MetacognitiveGate::with_policy(GatePolicy::default(), Some(&wb), None).unwrap();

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
        ShapedTensor::from_vec(vec![1.0, -0.0, 0.5, 0.25]),
    );
    map_before.insert("b1".to_string(), ShapedTensor::from_vec(vec![0.0, 0.0]));

    let mut map_after = BTreeMap::new();
    map_after.insert(
        "W1".to_string(),
        ShapedTensor::from_vec(vec![1.1, 0.0, 0.5, 0.25]),
    );
    map_after.insert("b1".to_string(), ShapedTensor::from_vec(vec![0.0, 0.0]));

    let wb = WeightPayload::Map(map_before);
    let wa = WeightPayload::Map(map_after);
    let h_before = compute_weights_hash(&wb).unwrap();
    assert!(is_sha256_hex(&h_before));

    let run = |pid: &str, budget: f64| {
        let mut g = MetacognitiveGate::with_policy(GatePolicy::default(), Some(&wb), None).unwrap();
        let p = GateProposal {
            proposal_id: pid.to_string(),
            delta_norm: 0.1,
            budget_ratio: budget,
            forgetting_estimate: 0.01,
            weights_before: Some(wb.clone()),
            weights_after: Some(wa.clone()),
            model_hash_before: Some(h_before.clone()),
            target_scope: Some("lifelong_projector.encoder".into()),
            forgetting_evidence: None,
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
    let mut gate = MetacognitiveGate::with_policy(policy, Some(&wb0), None).unwrap();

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
fn compute_weights_hash_distinguishes_tensor_shapes_with_identical_flat_data() {
    let flat = WeightPayload::Vector {
        shape: vec![4],
        data: vec![1.0, 2.0, 3.0, 4.0],
    };
    let matrix = WeightPayload::Vector {
        shape: vec![2, 2],
        data: vec![1.0, 2.0, 3.0, 4.0],
    };
    assert_ne!(
        compute_weights_hash(&flat).unwrap(),
        compute_weights_hash(&matrix).unwrap(),
        "tensores com mesma carga plana e formatos diferentes devem gerar hashes distintos"
    );
}

#[test]
fn zero_delta_transition_replay_is_rejected() {
    let w0 = vec![1.0, 0.0, 0.0, 0.0];
    let wb = WeightPayload::vector(w0.clone());
    let mut gate = MetacognitiveGate::with_policy(GatePolicy::default(), Some(&wb), None).unwrap();

    let p1 = make_proposal("zero-1", &w0, &[0.0, 0.0, 0.0, 0.0]);
    let d1 = gate.evaluate_proposal(&p1);
    assert!(d1.approved);
    assert_eq!(d1.status, STATUS_AUTHORIZED);

    // Nova proposta com proposal_id distinto mas mesma transição (h0 -> h0) deve ser rejeitada por replay.
    let p2 = make_proposal("zero-2", &w0, &[0.0, 0.0, 0.0, 0.0]);
    let d2 = gate.evaluate_proposal(&p2);
    assert!(!d2.approved);
    assert_eq!(d2.status, REJECTED_APPROVAL_REPLAY);
}

#[test]
fn recomputed_budget_ratio_and_forgetting_evidence_are_enforced_fail_closed() {
    let w0 = vec![0.0, 0.0, 0.0, 0.0];
    let wb = WeightPayload::vector(w0.clone());
    let policy = GatePolicy::new(
        5.0,
        0.5,
        0.15,
        2.0,
        1e-6,
        vec!["lifelong_projector.encoder".into()],
    )
    .unwrap();
    let mut gate = MetacognitiveGate::with_policy(policy, Some(&wb), None).unwrap();

    // Declara budget_ratio=0.1, mas recomputado é 1.2 / 2.0 = 0.6 > max_budget_ratio (0.5).
    let mut p_budget = make_proposal("recomp-budget", &w0, &[1.2, 0.0, 0.0, 0.0]);
    p_budget.budget_ratio = 0.1;
    let d_budget = gate.evaluate_proposal(&p_budget);
    assert!(!d_budget.approved);
    assert_eq!(d_budget.status, REJECTED_BUDGET_EXHAUSTED);

    // Declara forgetting_estimate=0.01, mas forgetting_evidence.measured_forgetting=0.25 > 0.15.
    let mut p_forget = make_proposal("forgetting-evidence", &w0, &[0.5, 0.0, 0.0, 0.0]);
    p_forget.forgetting_estimate = 0.01;
    p_forget.forgetting_evidence = Some(arkhe_metacognition::ForgettingEvidence {
        measured_forgetting: 0.25,
        source: "probe".to_string(),
        digest_hex: Some("a".repeat(64)),
    });
    let d_forget = gate.evaluate_proposal(&p_forget);
    assert!(!d_forget.approved);
    assert_eq!(d_forget.status, REJECTED_CATASTROPHIC_FORGETTING_RISK);
}

#[test]
fn restore_state_rejects_tampered_snapshots() {
    let w0 = vec![1.0, 0.5, -0.5, 0.25];
    let step1 = vec![0.1, 0.0, 0.0, 0.0];
    let wb0 = WeightPayload::vector(w0.clone());
    let mut gate = MetacognitiveGate::with_policy(GatePolicy::default(), Some(&wb0), None).unwrap();

    let d1 = gate.evaluate_proposal(&make_proposal("tamper-1", &w0, &step1));
    assert!(d1.approved);
    let base = gate.capture_state();

    // 1. Sequência não contígua no ledger.
    let mut bad_seq = base.clone();
    bad_seq.ledger[0].sequence = 5;
    assert!(gate.restore_state(bad_seq).is_err());

    // 2. proof_hash inválido.
    let mut bad_proof = base.clone();
    bad_proof.ledger[0].proof_hash = "nao-e-sha256".to_string();
    assert!(gate.restore_state(bad_proof).is_err());

    // 3. cumulative_delta_norm divergente da soma do ledger.
    let mut bad_cum = base.clone();
    bad_cum.cumulative_delta_norm = 0.0;
    assert!(gate.restore_state(bad_cum).is_err());

    // 4. proposal_id aprovado ausente de consumed_proposal_ids.
    let mut bad_consumed = base.clone();
    bad_consumed.consumed_proposal_ids.clear();
    assert!(gate.restore_state(bad_consumed).is_err());

    // 5. Transição aprovada ausente de approved_transitions.
    let mut bad_trans = base.clone();
    bad_trans.approved_transitions.clear();
    assert!(gate.restore_state(bad_trans).is_err());
}
