use sadi_abin_afir_verifier::{
    compute_autonomy_state, Action, Afir, AfirSignature, AfirTipo, AfirVerifier, AgentTrustLevel,
    AutonomySignals, AutonomyState, AutonomyThresholds, DataProvenance, LegalBasisRef,
    LegalScopeType, PrivacyBudgetEntry, SourceAuthorityLevel, TopologyMonitor,
    ML_DSA_65_PUBKEY_HEX_LEN, ML_DSA_65_SIG_HEX_LEN,
};
use std::hint::black_box;
use std::time::Instant;

fn valid_sha(ch: char) -> String {
    format!("sha256:{}", std::iter::repeat(ch).take(64).collect::<String>())
}

fn sample_afir() -> Afir {
    Afir {
        schema_version: "sadi-abin.afir/5.0.0-draft".into(),
        id: "00000000-0000-0000-0000-000000000001".into(),
        tipo: AfirTipo::Inferencia,
        timestamp: "2026-12-20T15:00:00Z".into(),
        model_digest: Some(valid_sha('a')),
        build_provenance_ref: Some("in-toto://build/001".into()),
        runtime_attestation_digest: Some(valid_sha('b')),
        input_commitment: valid_sha('c'),
        output_commitment: valid_sha('d'),
        nullifier: valid_sha('e'),
        legal_basis_ref: LegalBasisRef {
            operation_id: "op_001".into(),
            scope_type: LegalScopeType::InternalLgpdStf,
            norm_ref: "Lei 9.883/1999".into(),
            evidence_sha256: valid_sha('1'),
            judicial_grant_ref: None,
        },
        intrusive_technique: false,
        source_authority_level: Some(SourceAuthorityLevel::Central),
        funding_authority_ref: Some("LOA-2026-ABIN".into()),
        pii_redaction_policy: "policy-pii-v5".into(),
        retention_max_afir: "2028-12-20T00:00:00Z".into(),
        dek_ref: "hsm://dek/subject-001".into(),
        crypto_shred_timestamp: None,
        agent_trust_level: AgentTrustLevel::Privileged,
        data_provenance: DataProvenance::Internal,
        vrf_output: None,
        vrf_proof: None,
        privacy_budget_trace: vec![PrivacyBudgetEntry {
            stage: "L6_INFERENCIA".into(),
            epsilon_consumed: 0.01,
            delta_consumed: 1e-9,
            coupling_factor: 0.5,
            cumulative_epsilon: 0.05,
            cumulative_delta: 1e-8,
        }],
        autonomy_signals: AutonomySignals {
            uncertainty: 0.20,
            impact: 0.30,
            irreversibility: 0.0,
            contestation: 0.0,
        },
        autonomy_state: AutonomyState::Normal,
        hitl_decision: None,
        red_team_dissent: None,
        signature: AfirSignature {
            algorithm: "ML-DSA-65".into(),
            signer_role: "EVIDENCE_PRODUCER".into(),
            public_key_hex: "a".repeat(ML_DSA_65_PUBKEY_HEX_LEN),
            signature_hex: "b".repeat(ML_DSA_65_SIG_HEX_LEN),
        },
    }
}

fn main() {
    let iters: u64 = 50_000;
    let verifier = AfirVerifier::default();
    let afir = sample_afir();
    let thresholds = AutonomyThresholds::default();

    // 1. AfirVerifier::verify (estrutural — sem criptografia ML-DSA-65 real)
    let t0 = Instant::now();
    for _ in 0..iters {
        let res = verifier.verify(black_box(&afir), true, true);
        let _ = black_box(res);
    }
    let dt = t0.elapsed();
    println!(
        "verify_afir (structural): {} iters in {:?} ({:.2} us/op, {:.0} ops/s)",
        iters,
        dt,
        dt.as_secs_f64() * 1e6 / iters as f64,
        iters as f64 / dt.as_secs_f64()
    );

    // 2. compute_autonomy_state (B02)
    let t1 = Instant::now();
    for _ in 0..iters {
        let s = compute_autonomy_state(black_box(afir.autonomy_signals), true, true, &thresholds);
        let _ = black_box(s);
    }
    let dt1 = t1.elapsed();
    println!(
        "compute_autonomy_state:   {} iters in {:?} ({:.3} us/op, {:.0} ops/s)",
        iters,
        dt1,
        dt1.as_secs_f64() * 1e6 / iters as f64,
        iters as f64 / dt1.as_secs_f64()
    );

    // 3. TopologyMonitor (ciclo completo de 2 requisições concorrentes)
    let mon_iters: u64 = 10_000;
    let t2 = Instant::now();
    for _ in 0..mon_iters {
        let mut m = TopologyMonitor::new(1);
        for r in ["req1", "req2"] {
            m.check_transition(
                r,
                Action::SubmitRequest {
                    intrusive: false,
                    has_legal_grant: false,
                    source_quarantined: false,
                },
            )
            .unwrap();
            m.check_transition(r, Action::AuthorizeCollection).unwrap();
            m.check_transition(r, Action::RunInference).unwrap();
            m.check_transition(
                r,
                Action::RedTeamCheck {
                    dissent: false,
                    high_impact: false,
                },
            )
            .unwrap();
        }
        m.check_transition("req1", Action::EnterHitlGate).unwrap();
        m.check_transition(
            "req1",
            Action::HitlApprove {
                rationale_present: true,
                second_analyst_approved: false,
            },
        )
        .unwrap();
        m.check_transition("req1", Action::CommitAfir).unwrap();
        m.check_transition("req2", Action::EnterHitlGate).unwrap();
        m.check_transition(
            "req2",
            Action::HitlApprove {
                rationale_present: true,
                second_analyst_approved: false,
            },
        )
        .unwrap();
        m.check_transition("req2", Action::CommitAfir).unwrap();
        m.check_transition("audit", Action::AuditReadMmr).unwrap();
        let _ = black_box(m.mmr_length_matches_logged());
    }
    let dt2 = t2.elapsed();
    println!(
        "topology_monitor_2req:    {} iters in {:?} ({:.2} us/op, {:.0} ops/s)",
        mon_iters,
        dt2,
        dt2.as_secs_f64() * 1e6 / mon_iters as f64,
        mon_iters as f64 / dt2.as_secs_f64()
    );
}
