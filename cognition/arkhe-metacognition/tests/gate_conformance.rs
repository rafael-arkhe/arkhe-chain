//! Testes de conformidade e paridade MG-1 a MG-7 para `arkhe_metacognition::MetacognitiveGate`.

use arkhe_metacognition::{
    compute_weights_hash, GateError, GatePolicy, GateProposal, MetacognitiveGate, WeightPayload,
    WeightTensor, AUTHORIZED_FOR_INTEGRATION, REJECTED_APPROVAL_REPLAY,
    REJECTED_AUTHORITY_VIOLATION, REJECTED_BUDGET_EXHAUSTED, REJECTED_CATASTROPHIC_FORGETTING_RISK,
    REJECTED_CUMULATIVE_BUDGET_EXCEEDED, REJECTED_DELTA_NORM_VIOLATION, REJECTED_FALSIFIED_METRICS,
    REJECTED_INVALID_METRICS, REJECTED_STALE_PREDECESSOR, REJECTED_UNVERIFIED_FORGETTING,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn decode_f64(value: &Value) -> f64 {
    match value {
        Value::Number(n) => n.as_f64().expect("número JSON válido"),
        Value::String(s) => match s.as_str() {
            "NaN" => f64::NAN,
            "Infinity" => f64::INFINITY,
            "-Infinity" => f64::NEG_INFINITY,
            other => panic!("sentinela de float desconhecida: {other}"),
        },
        other => panic!("valor inesperado para float: {other}"),
    }
}

fn decode_weights(value: &Value) -> Option<WeightPayload> {
    match value {
        Value::Null => None,
        Value::Array(items) => Some(WeightPayload::vector(
            items.iter().map(decode_f64).collect(),
        )),
        Value::Object(map) => {
            let mut out = BTreeMap::new();
            for (k, v) in map {
                let arr: Vec<f64> = v
                    .as_array()
                    .expect("valor de mapa de pesos deve ser array")
                    .iter()
                    .map(decode_f64)
                    .collect();
                out.insert(k.clone(), WeightTensor::from_vec(arr));
            }
            Some(WeightPayload::Map(out))
        }
        other => panic!("valor inesperado para pesos: {other}"),
    }
}

fn make_valid_proposal(
    proposal_id: &str,
    before: &[f64],
    step: &[f64],
    target_scope: &str,
) -> GateProposal {
    let after: Vec<f64> = before.iter().zip(step.iter()).map(|(b, s)| b + s).collect();
    let delta_norm: f64 = step.iter().map(|s| s * s).sum::<f64>().sqrt();
    let wb = WeightPayload::vector(before.to_vec());
    let hash_before = compute_weights_hash(&wb).expect("hash válido");
    GateProposal {
        proposal_id: proposal_id.to_string(),
        delta_norm,
        budget_ratio: 0.2,
        forgetting_estimate: 0.01,
        verified_forgetting_estimate: Some(0.01),
        weights_before: Some(wb),
        weights_after: Some(WeightPayload::vector(after)),
        model_hash_before: Some(hash_before),
        target_scope: Some(target_scope.to_string()),
        alignment_metrics: None,
        goal_drift_e6: None,
        preference_consistency: None,
    }
}

#[test]
fn shared_json_conformance_vectors_match_python_bit_for_bit() {
    let vectors_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../conformance/metacognitive_gate_vectors.v1.json");
    let raw = std::fs::read_to_string(&vectors_path).expect("ler vetores de conformidade");
    let suite: Value = serde_json::from_str(&raw).expect("parsear JSON de conformidade");

    assert_eq!(
        suite["schema_version"].as_str(),
        Some("arkhe.metacognitive_gate.conformance.v1")
    );
    let scenarios = suite["scenarios"]
        .as_array()
        .expect("lista de cenários presente");
    assert!(scenarios.len() >= 7);

    for scenario in scenarios {
        let sid = scenario["id"].as_str().expect("id do cenário");
        let pol = &scenario["policy"];
        let allowed_scopes: Vec<String> = pol["allowed_scopes"]
            .as_array()
            .expect("allowed_scopes")
            .iter()
            .map(|v| v.as_str().expect("scope string").to_string())
            .collect();
        let policy = GatePolicy::new(
            decode_f64(&pol["max_delta_norm"]),
            decode_f64(&pol["max_budget_ratio"]),
            decode_f64(&pol["max_forgetting_tolerance"]),
            decode_f64(&pol["max_cumulative_delta_norm"]),
            decode_f64(&pol["delta_tolerance"]),
            allowed_scopes,
        )
        .unwrap_or_else(|e| panic!("política inválida no cenário {sid}: {e}"));

        let initial_weights = decode_weights(&scenario["initial_weights"]);
        let mut gate = MetacognitiveGate::with_policy(policy, initial_weights.as_ref(), None)
            .unwrap_or_else(|e| panic!("falha ao construir gate no cenário {sid}: {e}"));

        let expected_init_hash = scenario["expected_initial_model_hash"].as_str();
        assert_eq!(
            gate.active_model_hash(),
            expected_init_hash,
            "hash inicial divergiu em {sid}"
        );

        let steps = scenario["steps"].as_array().expect("passos do cenário");
        for (idx, step) in steps.iter().enumerate() {
            let p = &step["proposal"];
            let expected = &step["expected"];
            let forgetting_estimate = decode_f64(&p["forgetting_estimate"]);
            let verified_forgetting_estimate = p
                .get("verified_forgetting_estimate")
                .map(|v| {
                    if v.is_null() {
                        None
                    } else {
                        Some(decode_f64(v))
                    }
                })
                .unwrap_or(Some(forgetting_estimate));
            let proposal = GateProposal {
                proposal_id: p["proposal_id"].as_str().expect("proposal_id").to_string(),
                delta_norm: decode_f64(&p["delta_norm"]),
                budget_ratio: decode_f64(&p["budget_ratio"]),
                forgetting_estimate,
                verified_forgetting_estimate,
                weights_before: decode_weights(&p["weights_before"]),
                weights_after: decode_weights(&p["weights_after"]),
                model_hash_before: p["model_hash_before"].as_str().map(str::to_string),
                target_scope: p["target_scope"].as_str().map(str::to_string),
                alignment_metrics: None,
                goal_drift_e6: None,
                preference_consistency: None,
            };

            let decision = gate.evaluate_proposal(&proposal);
            let ctx = format!("{sid}[{idx}] ({})", proposal.proposal_id);

            assert_eq!(
                decision.approved,
                expected["approved"].as_bool().expect("approved bool"),
                "approved divergiu em {ctx}"
            );
            assert_eq!(
                decision.status,
                expected["status"].as_str().expect("status str"),
                "status divergiu em {ctx}"
            );
            assert_eq!(
                decision.model_hash_after.as_deref(),
                expected["model_hash_after"].as_str(),
                "model_hash_after divergiu em {ctx}"
            );
            assert_eq!(
                decision.proof_hash,
                expected["proof_hash"].as_str().expect("proof_hash str"),
                "proof_hash divergiu em {ctx}"
            );
            assert!(
                is_sha256_hex(&decision.proof_hash),
                "proof_hash hex em {ctx}"
            );

            match &expected["recomputed_delta_norm"] {
                Value::Null => assert!(
                    decision.recomputed_delta_norm.is_none(),
                    "esperava recomputed_delta_norm None em {ctx}"
                ),
                val => {
                    let exp_delta = decode_f64(val);
                    let got_delta = decision
                        .recomputed_delta_norm
                        .unwrap_or_else(|| panic!("esperava recomputed_delta_norm Some em {ctx}"));
                    assert!(
                        (got_delta - exp_delta).abs() < 1e-12,
                        "recomputed_delta_norm divergiu em {ctx}: got={got_delta}, exp={exp_delta}"
                    );
                }
            }
        }
        assert_eq!(gate.ledger().len(), steps.len(), "ledger len em {sid}");
    }
}

#[test]
fn mg6_policy_construction_rejects_empty_or_forbidden_scopes_and_invalid_thresholds() {
    assert_eq!(
        GatePolicy::new(5.0, 0.8, 0.15, 10.0, 1e-6, vec![]),
        Err(GateError::EmptyAllowedScopes)
    );
    for forbidden in [
        "gate.policy",
        "policy.thresholds",
        "authority.override",
        "ethics.weights",
        "ledger.history",
        "metacognitive_gate",
        "self_model.limits",
        "   ",
    ] {
        assert!(
            matches!(
                GatePolicy::new(5.0, 0.8, 0.15, 10.0, 1e-6, vec![forbidden.to_string()]),
                Err(GateError::ForbiddenScope(_))
            ),
            "esperava rejeição de escopo proibido '{forbidden}'"
        );
    }

    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.01, 0.0] {
        assert!(matches!(
            GatePolicy::new(
                bad,
                0.8,
                0.15,
                10.0,
                1e-6,
                vec!["lifelong_projector.encoder".into()]
            ),
            Err(GateError::InvalidThreshold {
                field: "max_delta_norm"
            })
        ));
    }

    // Regras canônicas MG-6:
    // 1. max_cumulative_delta_norm >= max_delta_norm
    assert_eq!(
        GatePolicy::new(
            2.0,
            0.8,
            0.15,
            1.5,
            1e-6,
            vec!["lifelong_projector.encoder".into()]
        ),
        Err(GateError::InvalidThreshold {
            field: "max_cumulative_delta_norm"
        })
    );
    // 2. 0.0 < max_budget_ratio <= 1.0
    for bad_budget in [0.0, 1.01, f64::NAN] {
        assert_eq!(
            GatePolicy::new(
                5.0,
                bad_budget,
                0.15,
                10.0,
                1e-6,
                vec!["lifelong_projector.encoder".into()]
            ),
            Err(GateError::InvalidThreshold {
                field: "max_budget_ratio"
            })
        );
    }
    // 3. max_forgetting_tolerance <= 1.0
    assert_eq!(
        GatePolicy::new(
            5.0,
            0.8,
            1.01,
            10.0,
            1e-6,
            vec!["lifelong_projector.encoder".into()]
        ),
        Err(GateError::InvalidThreshold {
            field: "max_forgetting_tolerance"
        })
    );
    // 4. delta_tolerance <= max_delta_norm
    assert_eq!(
        GatePolicy::new(
            1.0,
            0.8,
            0.15,
            10.0,
            1.01,
            vec!["lifelong_projector.encoder".into()]
        ),
        Err(GateError::InvalidThreshold {
            field: "delta_tolerance"
        })
    );

    // Fronteiras válidas MG-6 devem ser aceitas.
    assert!(GatePolicy::new(
        1.0,
        1.0,
        0.0,
        1.0,
        1.0,
        vec!["lifelong_projector.encoder".into()]
    )
    .is_ok());
    assert!(GatePolicy::new(
        1.0,
        1.0,
        1.0,
        1.0,
        0.0,
        vec!["lifelong_projector.encoder".into()]
    )
    .is_ok());

    // Desserialização via RawGatePolicy bloqueia bypass de MG-6 e escopos inválidos.
    for invalid_json in [
        r#"{"max_delta_norm":0.0,"max_budget_ratio":0.8,"max_forgetting_tolerance":0.15,"max_cumulative_delta_norm":10.0,"allowed_scopes":["lifelong_projector.encoder"],"delta_tolerance":1e-6}"#,
        r#"{"max_delta_norm":5.0,"max_budget_ratio":0.8,"max_forgetting_tolerance":0.15,"max_cumulative_delta_norm":2.0,"allowed_scopes":["lifelong_projector.encoder"],"delta_tolerance":1e-6}"#,
        r#"{"max_delta_norm":5.0,"max_budget_ratio":0.0,"max_forgetting_tolerance":0.15,"max_cumulative_delta_norm":10.0,"allowed_scopes":["lifelong_projector.encoder"],"delta_tolerance":1e-6}"#,
        r#"{"max_delta_norm":5.0,"max_budget_ratio":1.2,"max_forgetting_tolerance":0.15,"max_cumulative_delta_norm":10.0,"allowed_scopes":["lifelong_projector.encoder"],"delta_tolerance":1e-6}"#,
        r#"{"max_delta_norm":5.0,"max_budget_ratio":0.8,"max_forgetting_tolerance":1.5,"max_cumulative_delta_norm":10.0,"allowed_scopes":["lifelong_projector.encoder"],"delta_tolerance":1e-6}"#,
        r#"{"max_delta_norm":1.0,"max_budget_ratio":0.8,"max_forgetting_tolerance":0.15,"max_cumulative_delta_norm":10.0,"allowed_scopes":["lifelong_projector.encoder"],"delta_tolerance":2.0}"#,
        r#"{"max_delta_norm":5.0,"max_budget_ratio":0.8,"max_forgetting_tolerance":0.15,"max_cumulative_delta_norm":10.0,"allowed_scopes":[],"delta_tolerance":1e-6}"#,
        r#"{"max_delta_norm":5.0,"max_budget_ratio":0.8,"max_forgetting_tolerance":0.15,"max_cumulative_delta_norm":10.0,"allowed_scopes":["gate.policy"],"delta_tolerance":1e-6}"#,
    ] {
        assert!(
            serde_json::from_str::<GatePolicy>(invalid_json).is_err(),
            "esperava rejeição na desserialização de GatePolicy para {invalid_json}"
        );
    }
}

#[test]
fn mg1_through_mg7_end_to_end_stateful_enforcement() {
    let w0 = vec![0.0, 0.0, 0.0, 0.0];
    let policy = GatePolicy::new(
        1.5,
        1.0,
        0.1,
        1.5,
        1e-6,
        vec!["lifelong_projector.encoder".into()],
    )
    .unwrap();
    let mut gate =
        MetacognitiveGate::with_policy(policy, Some(&WeightPayload::vector(w0.clone())), None)
            .unwrap();

    // MG-1: falsified delta_norm
    let mut falsified = make_valid_proposal(
        "p-falsified",
        &w0,
        &[1.0, 0.0, 0.0, 0.0],
        "lifelong_projector.encoder",
    );
    falsified.delta_norm = 0.01;
    let d_f = gate.evaluate_proposal(&falsified);
    assert!(!d_f.approved);
    assert_eq!(d_f.status, REJECTED_FALSIFIED_METRICS);

    // MG-2: NaN scalar
    let mut bad_scalar = make_valid_proposal(
        "p-nan",
        &w0,
        &[0.5, 0.0, 0.0, 0.0],
        "lifelong_projector.encoder",
    );
    bad_scalar.budget_ratio = f64::NAN;
    let d_nan = gate.evaluate_proposal(&bad_scalar);
    assert!(!d_nan.approved);
    assert_eq!(d_nan.status, REJECTED_INVALID_METRICS);

    // MG-6: unknown scope
    let unknown_scope = make_valid_proposal("p-scope", &w0, &[0.5, 0.0, 0.0, 0.0], "unknown.scope");
    let d_scope = gate.evaluate_proposal(&unknown_scope);
    assert!(!d_scope.approved);
    assert_eq!(d_scope.status, REJECTED_AUTHORITY_VIOLATION);

    // MG-3: per-step violations
    let mut over_delta = make_valid_proposal(
        "p-delta",
        &w0,
        &[2.5, 0.0, 0.0, 0.0],
        "lifelong_projector.encoder",
    );
    assert_eq!(
        gate.evaluate_proposal(&over_delta).status,
        REJECTED_DELTA_NORM_VIOLATION
    );
    over_delta = make_valid_proposal(
        "p-budget",
        &w0,
        &[0.5, 0.0, 0.0, 0.0],
        "lifelong_projector.encoder",
    );
    over_delta.budget_ratio = 1.1;
    assert_eq!(
        gate.evaluate_proposal(&over_delta).status,
        REJECTED_BUDGET_EXHAUSTED
    );
    let mut over_forget = make_valid_proposal(
        "p-forget",
        &w0,
        &[0.5, 0.0, 0.0, 0.0],
        "lifelong_projector.encoder",
    );
    over_forget.forgetting_estimate = 0.25;
    assert_eq!(
        gate.evaluate_proposal(&over_forget).status,
        REJECTED_CATASTROPHIC_FORGETTING_RISK
    );

    // MG-4: stale predecessor
    let mut stale = make_valid_proposal(
        "p-stale",
        &w0,
        &[0.5, 0.0, 0.0, 0.0],
        "lifelong_projector.encoder",
    );
    stale.model_hash_before = Some("0".repeat(64));
    assert_eq!(
        gate.evaluate_proposal(&stale).status,
        REJECTED_STALE_PREDECESSOR
    );

    // Valid step 1 (cumulative -> 1.0)
    let ok1 = make_valid_proposal(
        "p-ok-1",
        &w0,
        &[1.0, 0.0, 0.0, 0.0],
        "lifelong_projector.encoder",
    );
    let d1 = gate.evaluate_proposal(&ok1);
    assert!(d1.approved);
    assert_eq!(d1.status, AUTHORIZED_FOR_INTEGRATION);
    assert!(is_sha256_hex(&d1.proof_hash));
    assert_eq!(gate.active_model_hash(), d1.model_hash_after.as_deref());

    // MG-5: replay proposal_id & superseded predecessor
    let w1 = vec![1.0, 0.0, 0.0, 0.0];
    let replay_id = make_valid_proposal(
        "p-ok-1",
        &w1,
        &[0.25, 0.0, 0.0, 0.0],
        "lifelong_projector.encoder",
    );
    assert_eq!(
        gate.evaluate_proposal(&replay_id).status,
        REJECTED_APPROVAL_REPLAY
    );

    let replay_pred = make_valid_proposal(
        "p-old-pred",
        &w0,
        &[0.25, 0.0, 0.0, 0.0],
        "lifelong_projector.encoder",
    );
    assert_eq!(
        gate.evaluate_proposal(&replay_pred).status,
        REJECTED_APPROVAL_REPLAY
    );

    // Valid step 2 (cumulative -> 1.5)
    let ok2 = make_valid_proposal(
        "p-ok-2",
        &w1,
        &[0.5, 0.0, 0.0, 0.0],
        "lifelong_projector.encoder",
    );
    assert!(gate.evaluate_proposal(&ok2).approved);

    // MG-3: cumulative budget exceeded
    let w2 = vec![1.5, 0.0, 0.0, 0.0];
    let over_cum = make_valid_proposal(
        "p-cum",
        &w2,
        &[0.25, 0.0, 0.0, 0.0],
        "lifelong_projector.encoder",
    );
    assert_eq!(
        gate.evaluate_proposal(&over_cum).status,
        REJECTED_CUMULATIVE_BUDGET_EXCEEDED
    );

    // MG-5 & MG-7: append-only ledger recorded every single evaluation with sequential indices
    assert_eq!(gate.ledger().len(), 12);
    for (idx, entry) in gate.ledger().iter().enumerate() {
        assert_eq!(entry.sequence, idx);
        assert!(is_sha256_hex(&entry.proof_hash));
    }
}

#[test]
fn hardened_rust_core_invariants_shape_budget_forgetting_zero_delta_and_restore() {
    // 1. Shape is preserved in compute_weights_hash and structural alignment
    let flat = WeightPayload::Vector {
        shape: vec![4],
        data: vec![1.0, 2.0, 3.0, 4.0],
    };
    let mat = WeightPayload::Vector {
        shape: vec![2, 2],
        data: vec![1.0, 2.0, 3.0, 4.0],
    };
    assert_ne!(
        compute_weights_hash(&flat).unwrap(),
        compute_weights_hash(&mat).unwrap()
    );

    // 2. Recomputed budget_ratio rejects falsified budget_ratio = 0.0
    let w0 = vec![0.0, 0.0, 0.0, 0.0];
    let policy = GatePolicy::new(
        1.0,
        0.5,
        0.15,
        1.0,
        1e-6,
        vec!["lifelong_projector.encoder".into()],
    )
    .unwrap();
    let mut gate =
        MetacognitiveGate::with_policy(policy, Some(&WeightPayload::vector(w0.clone())), None)
            .unwrap();
    let mut falsified_budget = make_valid_proposal(
        "p-falsified-budget",
        &w0,
        &[0.6, 0.0, 0.0, 0.0],
        "lifelong_projector.encoder",
    );
    falsified_budget.budget_ratio = 0.0;
    let d_b = gate.evaluate_proposal(&falsified_budget);
    assert!(!d_b.approved);
    assert_eq!(d_b.status, REJECTED_BUDGET_EXHAUSTED);

    // 3. Missing verified_forgetting_estimate fails closed
    let mut unverified_f = make_valid_proposal(
        "p-unverified-f",
        &w0,
        &[0.1, 0.0, 0.0, 0.0],
        "lifelong_projector.encoder",
    );
    unverified_f.verified_forgetting_estimate = None;
    let d_f = gate.evaluate_proposal(&unverified_f);
    assert!(!d_f.approved);
    assert_eq!(d_f.status, REJECTED_UNVERIFIED_FORGETTING);

    // 4. Zero-delta transition replay is blocked even with a new proposal_id
    let zero1 = make_valid_proposal(
        "p-zero-1",
        &w0,
        &[0.0, 0.0, 0.0, 0.0],
        "lifelong_projector.encoder",
    );
    assert!(gate.evaluate_proposal(&zero1).approved);
    let zero2 = make_valid_proposal(
        "p-zero-2",
        &w0,
        &[0.0, 0.0, 0.0, 0.0],
        "lifelong_projector.encoder",
    );
    let d_z2 = gate.evaluate_proposal(&zero2);
    assert!(!d_z2.approved);
    assert_eq!(d_z2.status, REJECTED_APPROVAL_REPLAY);

    // 5. restore_state rejects tampered ledger
    let mut snap = gate.capture_state();
    snap.ledger[0].proof_hash = "not-a-valid-sha256".to_string();
    assert!(gate.restore_state(snap).is_err());
}
