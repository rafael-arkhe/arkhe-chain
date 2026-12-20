use ml_dsa::{Generate, Keypair, MlDsa65, Signer, SigningKey};
use sadi_abin_afir_verifier::{
    cose::{unwrap_cose_afir, wrap_afir_in_cose},
    Afir, AfirSignature, AfirTipo, AgentTrustLevel, AutonomySignals, AutonomyState, DataProvenance,
    LegalBasisRef, LegalScopeType, PrivacyBudgetEntry, SourceAuthorityLevel,
};
use std::hint::black_box;
use std::time::Instant;

fn valid_sha(ch: char) -> String {
    format!("sha256:{}", std::iter::repeat(ch).take(64).collect::<String>())
}

fn sample_afir() -> Afir {
    let mut afir = Afir {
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
            public_key_hex: String::new(),
            signature_hex: String::new(),
        },
    };
    let sk = SigningKey::<MlDsa65>::generate();
    let sig = sk.sign(&afir.canonical_message());
    afir.signature.public_key_hex = hex::encode(sk.verifying_key().encode());
    afir.signature.signature_hex = hex::encode(sig.encode());
    afir
}

fn main() {
    let sk = SigningKey::<MlDsa65>::generate();
    let vk = sk.verifying_key();
    let afir = sample_afir();
    let cose_bytes = wrap_afir_in_cose(&afir, &sk).expect("wrap");
    println!("COSE_Sign1(AFiR CBOR + ML-DSA-65) size: {} bytes", cose_bytes.len());

    let wrap_iters: u64 = 200;
    let t0 = Instant::now();
    for _ in 0..wrap_iters {
        let res = wrap_afir_in_cose(black_box(&afir), black_box(&sk));
        let _ = black_box(res);
    }
    let dt0 = t0.elapsed();
    println!(
        "cose_wrap_afir:   {} iters in {:?} ({:.3} ms/op, {:.1} ops/s)",
        wrap_iters,
        dt0,
        dt0.as_secs_f64() * 1e3 / wrap_iters as f64,
        wrap_iters as f64 / dt0.as_secs_f64()
    );

    let unwrap_iters: u64 = 500;
    let t1 = Instant::now();
    for _ in 0..unwrap_iters {
        let res = unwrap_cose_afir(black_box(&cose_bytes), black_box(&vk));
        black_box(res).expect("unwrap");
    }
    let dt1 = t1.elapsed();
    println!(
        "cose_unwrap_afir: {} iters in {:?} ({:.3} ms/op, {:.1} ops/s)",
        unwrap_iters,
        dt1,
        dt1.as_secs_f64() * 1e3 / unwrap_iters as f64,
        unwrap_iters as f64 / dt1.as_secs_f64()
    );
}
