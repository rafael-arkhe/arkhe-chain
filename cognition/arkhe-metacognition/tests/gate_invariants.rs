use arkhe_metacognition::{
    compute_weights_hash, GatePolicy, GatePolicyError, GateProposal, MetacognitiveGate,
    WeightPayload, WeightTensor, AUTHORIZED_FOR_INTEGRATION, DEFAULT_ALLOWED_SCOPES,
    MAX_WEIGHT_ELEMENTS, REJECTED_APPROVAL_REPLAY, REJECTED_AUTHORITY_VIOLATION,
    REJECTED_BUDGET_EXHAUSTED, REJECTED_CATASTROPHIC_FORGETTING_RISK,
    REJECTED_CUMULATIVE_BUDGET_EXCEEDED, REJECTED_DELTA_NORM_VIOLATION, REJECTED_FALSIFIED_METRICS,
    REJECTED_INVALID_METRICS, REJECTED_STALE_PREDECESSOR,
};
use std::collections::BTreeMap;

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn make_valid_proposal(proposal_id: &str, weights_before: &[f64], step: &[f64]) -> GateProposal {
    let weights_after: Vec<f64> = weights_before
        .iter()
        .zip(step.iter())
        .map(|(w, s)| w + s)
        .collect();
    let real_delta: f64 = step.iter().map(|s| s * s).sum::<f64>().sqrt();
    let wb = WeightPayload::from_vec(weights_before.to_vec());
    let wa = WeightPayload::from_vec(weights_after);
    let hash_before = compute_weights_hash(&wb).expect("valid weights_before");
    GateProposal {
        proposal_id: proposal_id.to_string(),
        target_scope: "lifelong_projector.encoder".to_string(),
        delta_norm: real_delta,
        budget_ratio: 0.2,
        forgetting_estimate: 0.01,
        weights_before: Some(wb),
        weights_after: Some(wa),
        model_hash_before: Some(hash_before),
    }
}

#[test]
fn test_mg1_recomputes_delta_norm_and_rejects_falsified_or_missing_weights() {
    let w0 = [1.0, -2.0, 0.5, 0.25];
    let wb = WeightPayload::from_vec(w0.to_vec());
    let mut gate = MetacognitiveGate::with_policy(GatePolicy::default(), Some(&wb), None).unwrap();

    // Falsified delta_norm (declares 0.01 when actual L2 norm is 2.0)
    let mut falsified = make_valid_proposal("mg1-falsified", &w0, &[2.0, 0.0, 0.0, 0.0]);
    falsified.delta_norm = 0.01;
    let decision = gate.evaluate_proposal(&falsified);
    assert!(!decision.approved);
    assert_eq!(decision.status, REJECTED_FALSIFIED_METRICS);
    assert!((decision.recomputed_delta_norm.unwrap() - 2.0).abs() < 1e-6);
    assert!(is_sha256_hex(&decision.proof_hash));

    // Missing weights
    let missing = GateProposal {
        proposal_id: "mg1-missing".to_string(),
        target_scope: "lifelong_projector.encoder".to_string(),
        delta_norm: 0.1,
        budget_ratio: 0.2,
        forgetting_estimate: 0.01,
        weights_before: None,
        weights_after: None,
        model_hash_before: Some(compute_weights_hash(&wb).unwrap()),
    };
    let d_missing = gate.evaluate_proposal(&missing);
    assert!(!d_missing.approved);
    assert_eq!(d_missing.status, REJECTED_FALSIFIED_METRICS);
    assert!(is_sha256_hex(&d_missing.proof_hash));

    // Shape mismatch
    let mismatched = GateProposal {
        proposal_id: "mg1-shape".to_string(),
        target_scope: "lifelong_projector.encoder".to_string(),
        delta_norm: 0.1,
        budget_ratio: 0.2,
        forgetting_estimate: 0.01,
        weights_before: Some(wb.clone()),
        weights_after: Some(WeightPayload::from_vec(vec![0.0, 0.0])),
        model_hash_before: Some(compute_weights_hash(&wb).unwrap()),
    };
    let d_shape = gate.evaluate_proposal(&mismatched);
    assert!(!d_shape.approved);
    assert_eq!(d_shape.status, REJECTED_FALSIFIED_METRICS);
}

#[test]
fn test_mg2_rejects_malformed_scalar_inputs_and_non_finite_weights() {
    let w0 = [0.5, -0.5, 0.25, -0.25];
    let step = [0.1, 0.0, 0.0, 0.0];
    let wb = WeightPayload::from_vec(w0.to_vec());
    let mut gate = MetacognitiveGate::with_policy(GatePolicy::default(), Some(&wb), None).unwrap();

    let bad_values = [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.01];
    for (idx, bad) in bad_values.iter().enumerate() {
        let mut p1 = make_valid_proposal(&format!("mg2-delta-{idx}"), &w0, &step);
        p1.delta_norm = *bad;
        let d1 = gate.evaluate_proposal(&p1);
        assert!(!d1.approved);
        assert_eq!(d1.status, REJECTED_INVALID_METRICS);
        assert!(is_sha256_hex(&d1.proof_hash));

        let mut p2 = make_valid_proposal(&format!("mg2-budget-{idx}"), &w0, &step);
        p2.budget_ratio = *bad;
        let d2 = gate.evaluate_proposal(&p2);
        assert!(!d2.approved);
        assert_eq!(d2.status, REJECTED_INVALID_METRICS);
        assert!(is_sha256_hex(&d2.proof_hash));

        let mut p3 = make_valid_proposal(&format!("mg2-forget-{idx}"), &w0, &step);
        p3.forgetting_estimate = *bad;
        let d3 = gate.evaluate_proposal(&p3);
        assert!(!d3.approved);
        assert_eq!(d3.status, REJECTED_INVALID_METRICS);
        assert!(is_sha256_hex(&d3.proof_hash));
    }

    // Non-finite weight elements
    for (id, bad_w) in [("mg2-nan-w", f64::NAN), ("mg2-inf-w", f64::INFINITY)] {
        let p = GateProposal {
            proposal_id: id.to_string(),
            target_scope: "lifelong_projector.encoder".to_string(),
            delta_norm: 0.1,
            budget_ratio: 0.2,
            forgetting_estimate: 0.01,
            weights_before: Some(wb.clone()),
            weights_after: Some(WeightPayload::from_vec(vec![bad_w, 0.0, 0.0, 0.0])),
            model_hash_before: Some(compute_weights_hash(&wb).unwrap()),
        };
        let d = gate.evaluate_proposal(&p);
        assert!(!d.approved);
        assert_eq!(d.status, REJECTED_INVALID_METRICS);
    }

    // Oversized weight payload rejected fail-closed
    let huge = WeightPayload::from_vec(vec![0.0; MAX_WEIGHT_ELEMENTS + 1]);
    let p_huge = GateProposal {
        proposal_id: "mg2-huge".to_string(),
        target_scope: "lifelong_projector.encoder".to_string(),
        delta_norm: 0.0,
        budget_ratio: 0.1,
        forgetting_estimate: 0.0,
        weights_before: Some(huge.clone()),
        weights_after: Some(huge),
        model_hash_before: Some("0".repeat(64)),
    };
    let d_huge = gate.evaluate_proposal(&p_huge);
    assert!(!d_huge.approved);
    assert_eq!(d_huge.status, REJECTED_INVALID_METRICS);
}

#[test]
fn test_mg3_blocks_individual_and_cumulative_budget_violations() {
    let mut current = vec![0.0, 0.0, 0.0, 0.0];
    let wb = WeightPayload::from_vec(current.clone());
    let policy = GatePolicy::new(
        5.0,
        0.8,
        0.15,
        10.0,
        DEFAULT_ALLOWED_SCOPES
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        1e-6,
    )
    .unwrap();
    let mut gate = MetacognitiveGate::with_policy(policy, Some(&wb), None).unwrap();

    // Individual violations before consuming budget
    let big_delta = make_valid_proposal("mg3-delta", &current, &[6.0, 0.0, 0.0, 0.0]);
    assert_eq!(
        gate.evaluate_proposal(&big_delta).status,
        REJECTED_DELTA_NORM_VIOLATION
    );

    let mut big_budget = make_valid_proposal("mg3-budget", &current, &[0.5, 0.0, 0.0, 0.0]);
    big_budget.budget_ratio = 0.9;
    assert_eq!(
        gate.evaluate_proposal(&big_budget).status,
        REJECTED_BUDGET_EXHAUSTED
    );

    let mut big_forget = make_valid_proposal("mg3-forget", &current, &[0.5, 0.0, 0.0, 0.0]);
    big_forget.forgetting_estimate = 0.2;
    assert_eq!(
        gate.evaluate_proposal(&big_forget).status,
        REJECTED_CATASTROPHIC_FORGETTING_RISK
    );

    // Cumulative budget: 20 steps of 0.5 = 10.0 approved, remaining 80 rejected
    let step = [0.5, 0.0, 0.0, 0.0];
    let mut approved_count = 0usize;
    let mut blocked_count = 0usize;
    for idx in 0..100 {
        let p = make_valid_proposal(&format!("mg3-seq-{idx}"), &current, &step);
        let d = gate.evaluate_proposal(&p);
        assert!(is_sha256_hex(&d.proof_hash));
        if d.approved {
            approved_count += 1;
            for (c, s) in current.iter_mut().zip(step.iter()) {
                *c += s;
            }
        } else {
            assert_eq!(d.status, REJECTED_CUMULATIVE_BUDGET_EXCEEDED);
            blocked_count += 1;
        }
    }
    assert_eq!(approved_count, 20);
    assert_eq!(blocked_count, 80);
    assert!((gate.cumulative_delta_norm() - 10.0).abs() < 1e-6);
}

#[test]
fn test_mg4_enforces_active_model_hash_predecessor_binding() {
    let w0 = [1.0, 0.0, 0.0, 0.0];
    let step = [0.2, 0.0, 0.0, 0.0];
    let wb = WeightPayload::from_vec(w0.to_vec());
    let h0 = compute_weights_hash(&wb).unwrap();
    let mut gate = MetacognitiveGate::with_policy(GatePolicy::default(), Some(&wb), None).unwrap();
    assert_eq!(gate.active_model_hash(), Some(h0.as_str()));

    let mut stale = make_valid_proposal("mg4-stale", &w0, &step);
    stale.model_hash_before = Some("0".repeat(64));
    let d_stale = gate.evaluate_proposal(&stale);
    assert!(!d_stale.approved);
    assert_eq!(d_stale.status, REJECTED_STALE_PREDECESSOR);
    assert_eq!(gate.active_model_hash(), Some(h0.as_str()));

    let valid = make_valid_proposal("mg4-valid", &w0, &step);
    let d_ok = gate.evaluate_proposal(&valid);
    assert!(d_ok.approved);
    assert_eq!(d_ok.status, AUTHORIZED_FOR_INTEGRATION);
    let w1 = [1.2, 0.0, 0.0, 0.0];
    let h1 = compute_weights_hash(&WeightPayload::from_vec(w1.to_vec())).unwrap();
    assert_eq!(gate.active_model_hash(), Some(h1.as_str()));
    assert_eq!(d_ok.model_hash_after.as_deref(), Some(h1.as_str()));

    let fork = make_valid_proposal("mg4-fork", &[9.0, 9.0, 9.0, 9.0], &step);
    let d_fork = gate.evaluate_proposal(&fork);
    assert!(!d_fork.approved);
    assert_eq!(d_fork.status, REJECTED_STALE_PREDECESSOR);
    assert_eq!(gate.active_model_hash(), Some(h1.as_str()));
}

#[test]
fn test_mg5_prevents_replay_of_proposal_id_and_superseded_predecessor() {
    let w0 = [0.0, 1.0, 0.0, 0.0];
    let step = [0.25, 0.0, 0.0, 0.0];
    let wb = WeightPayload::from_vec(w0.to_vec());
    let mut gate = MetacognitiveGate::with_policy(GatePolicy::default(), Some(&wb), None).unwrap();

    let first = make_valid_proposal("mg5-p1", &w0, &step);
    assert!(gate.evaluate_proposal(&first).approved);

    let w1 = [0.25, 1.0, 0.0, 0.0];
    let replay_id = make_valid_proposal("mg5-p1", &w1, &step);
    let d_replay_id = gate.evaluate_proposal(&replay_id);
    assert!(!d_replay_id.approved);
    assert_eq!(d_replay_id.status, REJECTED_APPROVAL_REPLAY);

    let replay_pred = make_valid_proposal("mg5-p2", &w0, &[0.5, 0.0, 0.0, 0.0]);
    let d_replay_pred = gate.evaluate_proposal(&replay_pred);
    assert!(!d_replay_pred.approved);
    assert_eq!(d_replay_pred.status, REJECTED_APPROVAL_REPLAY);

    assert_eq!(gate.ledger().len(), 3);
}

#[test]
fn test_mg6_rejects_forbidden_scopes_and_invalid_policies() {
    let w0 = [0.0, 0.0, 0.0, 0.0];
    let step = [0.1, 0.0, 0.0, 0.0];
    let wb = WeightPayload::from_vec(w0.to_vec());
    let mut gate = MetacognitiveGate::with_policy(GatePolicy::default(), Some(&wb), None).unwrap();

    let forbidden_scopes = [
        "metacognitive_gate",
        "metacognitive_gate.max_delta_norm",
        "gate.policy",
        "policy.thresholds",
        "authority.override",
        "ethics.weights",
        "ledger.history",
        "unknown.scope",
        "",
    ];
    for (idx, scope) in forbidden_scopes.iter().enumerate() {
        let mut p = make_valid_proposal(&format!("mg6-attack-{idx}"), &w0, &step);
        p.target_scope = (*scope).to_string();
        let d = gate.evaluate_proposal(&p);
        assert!(!d.approved);
        assert_eq!(d.status, REJECTED_AUTHORITY_VIOLATION);
        assert!(is_sha256_hex(&d.proof_hash));
    }

    let err =
        GatePolicy::new(5.0, 0.8, 0.15, 10.0, vec!["gate.policy".to_string()], 1e-6).unwrap_err();
    assert!(matches!(err, GatePolicyError::ForbiddenScope(_)));
}

#[test]
fn test_mg7_proof_hash_is_deterministic_sha256_and_sensitive_to_all_fields() {
    let w0 = [0.2, -0.4, 0.6, -0.8];
    let step = [0.1, 0.0, 0.0, 0.0];
    let wb = WeightPayload::from_vec(w0.to_vec());

    let eval_fresh = |proposal_id: &str,
                      budget_ratio: f64,
                      forgetting: f64,
                      max_delta_norm: f64,
                      step_vec: [f64; 4]| {
        let policy = GatePolicy::new(
            max_delta_norm,
            0.8,
            0.15,
            10.0,
            DEFAULT_ALLOWED_SCOPES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            1e-6,
        )
        .unwrap();
        let mut g = MetacognitiveGate::with_policy(policy, Some(&wb), None).unwrap();
        let mut p = make_valid_proposal(proposal_id, &w0, &step_vec);
        p.budget_ratio = budget_ratio;
        p.forgetting_estimate = forgetting;
        g.evaluate_proposal(&p)
    };

    let baseline_a = eval_fresh("mg7-p1", 0.2, 0.01, 5.0, step);
    let baseline_b = eval_fresh("mg7-p1", 0.2, 0.01, 5.0, step);
    assert!(is_sha256_hex(&baseline_a.proof_hash));
    assert_eq!(baseline_a.proof_hash, baseline_b.proof_hash);

    let variants = [
        eval_fresh("mg7-p2", 0.2, 0.01, 5.0, step),
        eval_fresh("mg7-p1", 0.25, 0.01, 5.0, step),
        eval_fresh("mg7-p1", 0.2, 0.02, 5.0, step),
        eval_fresh("mg7-p1", 0.2, 0.01, 4.0, step),
        eval_fresh("mg7-p1", 0.2, 0.01, 5.0, [0.15, 0.0, 0.0, 0.0]),
        eval_fresh("mg7-p1", 0.95, 0.01, 5.0, step),
    ];
    for variant in variants {
        assert!(is_sha256_hex(&variant.proof_hash));
        assert_ne!(variant.proof_hash, baseline_a.proof_hash);
    }
}

#[test]
fn test_mapping_weights_and_flex_float_json_roundtrip() {
    let mut b_items = BTreeMap::new();
    b_items.insert(
        "W1".to_string(),
        WeightTensor {
            shape: vec![2, 2],
            data: vec![1.0, 0.0, -0.0, 1e-5],
        },
    );
    let mut a_items = BTreeMap::new();
    a_items.insert(
        "W1".to_string(),
        WeightTensor {
            shape: vec![2, 2],
            data: vec![1.1, 0.0, 0.0, 1e-5],
        },
    );
    let wb = WeightPayload::Mapping { items: b_items };
    let wa = WeightPayload::Mapping { items: a_items };
    let h0 = compute_weights_hash(&wb).unwrap();
    assert!(is_sha256_hex(&h0));

    let mut gate = MetacognitiveGate::with_policy(GatePolicy::default(), Some(&wb), None).unwrap();
    let proposal = GateProposal {
        proposal_id: "map-1".to_string(),
        target_scope: "lifelong_projector.encoder".to_string(),
        delta_norm: 0.1,
        budget_ratio: 0.2,
        forgetting_estimate: 0.01,
        weights_before: Some(wb),
        weights_after: Some(wa),
        model_hash_before: Some(h0),
    };
    let decision = gate.evaluate_proposal(&proposal);
    assert!(decision.approved);
    assert_eq!(decision.status, AUTHORIZED_FOR_INTEGRATION);

    // Tagged NaN/Inf JSON roundtrip
    let nan_json = r#"{"proposal_id":"nan-1","target_scope":"lifelong_projector.encoder","delta_norm":{"__float__":"NaN"},"budget_ratio":0.1,"forgetting_estimate":0.0}"#;
    let parsed: GateProposal = serde_json::from_str(nan_json).unwrap();
    assert!(parsed.delta_norm.is_nan());
    let d_nan = gate.evaluate_proposal(&parsed);
    assert!(!d_nan.approved);
    assert_eq!(d_nan.status, REJECTED_INVALID_METRICS);
}
