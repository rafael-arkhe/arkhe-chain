//! Suíte determinística de *fuzzing* / *property tests* adversariais para todos os parsers
//! e máquinas de estado do `sadi-abin-afir-verifier` (Opção D).
//!
//! Usa PRNG determinístico (`SplitMix64` com *seed* fixa) para reprodutibilidade exata em CI
//! e zero dependências externas adicionais.

use curve25519_dalek::{edwards::CompressedEdwardsY, scalar::Scalar};
use ml_dsa::{Generate, Keypair, MlDsa65, Signer, SigningKey};
use sadi_abin_afir_verifier::{
    compute_autonomy_state,
    cose::{unwrap_cose_afir_with_pk_bytes, wrap_afir_in_cose},
    crypto::verify_ml_dsa_65,
    ecvrf::{verify_ecvrf, EcvrfKeypair, EcvrfProof},
    zkp::{HitlDensityBoundProof, LegalBasisKnowledgeProof},
    Action, Afir, AfirSignature, AfirTipo, AgentTrustLevel, AutonomySignals, AutonomyState,
    AutonomyThresholds, DataProvenance, LegalBasisRef, LegalScopeType, PrivacyBudgetEntry,
    SourceAuthorityLevel, TopologyMonitor,
};

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    fn next_usize(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }

    fn next_f64_unit(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) / ((1u64 << 53) as f64)
    }

    fn next_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let chunk = self.next_u64().to_le_bytes();
            let take = (len - out.len()).min(8);
            out.extend_from_slice(&chunk[..take]);
        }
        out
    }

    fn next_hex(&mut self, byte_len: usize) -> String {
        hex::encode(self.next_bytes(byte_len))
    }
}

fn rand_sha(rng: &mut SplitMix64) -> String {
    format!("sha256:{}", rng.next_hex(32))
}

fn rand_afir(rng: &mut SplitMix64) -> Afir {
    let tipo = if rng.next_bool() {
        AfirTipo::Coleta
    } else {
        AfirTipo::Inferencia
    };
    let scope_type = if rng.next_bool() {
        LegalScopeType::InternalLgpdStf
    } else {
        LegalScopeType::InternationalTransferExcluded
    };
    let agent_trust_level = if rng.next_bool() {
        AgentTrustLevel::Privileged
    } else {
        AgentTrustLevel::Quarantined
    };
    let data_provenance = if rng.next_bool() {
        DataProvenance::Internal
    } else {
        DataProvenance::External
    };
    let auth_levels = [
        SourceAuthorityLevel::Central,
        SourceAuthorityLevel::Permanente,
        SourceAuthorityLevel::Dedicado,
        SourceAuthorityLevel::Associado,
        SourceAuthorityLevel::Federado,
    ];
    let states = [
        AutonomyState::Normal,
        AutonomyState::Reduced,
        AutonomyState::HumanOversightRequired,
        AutonomyState::SafeHalt,
    ];

    Afir {
        schema_version: "sadi-abin.afir/5.0.0-draft".into(),
        id: format!("id-{}", rng.next_u64()),
        tipo,
        timestamp: "2026-12-20T15:00:00Z".into(),
        model_digest: if rng.next_bool() {
            Some(rand_sha(rng))
        } else {
            None
        },
        build_provenance_ref: if rng.next_bool() {
            Some(format!("in-toto://build/{}", rng.next_u64()))
        } else {
            None
        },
        runtime_attestation_digest: if rng.next_bool() {
            Some(rand_sha(rng))
        } else {
            None
        },
        input_commitment: rand_sha(rng),
        output_commitment: rand_sha(rng),
        nullifier: rand_sha(rng),
        legal_basis_ref: LegalBasisRef {
            operation_id: format!("op-{}", rng.next_u64()),
            scope_type,
            norm_ref: "Lei 9.883/1999".into(),
            evidence_sha256: rand_sha(rng),
            judicial_grant_ref: None,
        },
        intrusive_technique: rng.next_bool(),
        source_authority_level: Some(auth_levels[rng.next_usize(auth_levels.len())]),
        funding_authority_ref: if rng.next_bool() {
            Some("LOA-2026".into())
        } else {
            None
        },
        pii_redaction_policy: "policy-v5".into(),
        retention_max_afir: "2028-12-20T00:00:00Z".into(),
        dek_ref: format!("hsm://dek/{}", rng.next_u64()),
        crypto_shred_timestamp: None,
        agent_trust_level,
        data_provenance,
        vrf_output: if rng.next_bool() {
            Some(rng.next_hex(64))
        } else {
            None
        },
        vrf_proof: if rng.next_bool() {
            Some(rng.next_hex(80))
        } else {
            None
        },
        privacy_budget_trace: vec![PrivacyBudgetEntry {
            stage: "L6_INFERENCIA".into(),
            epsilon_consumed: rng.next_f64_unit(),
            delta_consumed: rng.next_f64_unit() * 1e-6,
            coupling_factor: rng.next_f64_unit(),
            cumulative_epsilon: rng.next_f64_unit() * 10.0,
            cumulative_delta: rng.next_f64_unit() * 1e-5,
        }],
        autonomy_signals: AutonomySignals {
            uncertainty: rng.next_f64_unit(),
            impact: rng.next_f64_unit(),
            irreversibility: rng.next_f64_unit(),
            contestation: rng.next_f64_unit(),
        },
        autonomy_state: states[rng.next_usize(states.len())],
        hitl_decision: None,
        red_team_dissent: None,
        signature: AfirSignature {
            algorithm: "ML-DSA-65".into(),
            signer_role: "EVIDENCE_PRODUCER".into(),
            public_key_hex: String::new(),
            signature_hex: String::new(),
        },
    }
}

#[test]
fn fuzz_cose_parser_arbitrary_and_tampered_bytes() {
    let mut rng = SplitMix64::new(0xC05E_F022);
    let pk_dummy = [0u8; 1952];
    for _ in 0..1_000 {
        let len = rng.next_usize(512);
        let bytes = rng.next_bytes(len);
        assert!(unwrap_cose_afir_with_pk_bytes(&bytes, &pk_dummy).is_err());
    }

    // Corrupções e truncamentos de um envelope COSE válido
    let sk = SigningKey::<MlDsa65>::generate();
    let pk_bytes = sk.verifying_key().encode();
    let valid_afir = rand_afir(&mut rng);
    let valid_cose = wrap_afir_in_cose(&valid_afir, &sk).unwrap();

    for i in 0..300 {
        let mut mutated = valid_cose.clone();
        if i % 3 == 0 {
            let cut = rng.next_usize(mutated.len());
            mutated.truncate(cut);
        } else {
            let pos = rng.next_usize(mutated.len());
            mutated[pos] ^= 1 + (rng.next_u64() as u8 % 255);
        }
        assert!(unwrap_cose_afir_with_pk_bytes(&mutated, &pk_bytes).is_err());
    }
}

#[test]
fn fuzz_cbor_afir_round_trip_1000() {
    let mut rng = SplitMix64::new(0xCB08_1000);
    for _ in 0..1_000 {
        let afir = rand_afir(&mut rng);
        let mut buf = Vec::new();
        ciborium::into_writer(&afir, &mut buf).expect("CBOR encode");
        let decoded: Afir = ciborium::from_reader(buf.as_slice()).expect("CBOR decode");
        assert_eq!(afir, decoded);
    }
}

#[test]
fn fuzz_ecvrf_malformed_and_non_canonical_proofs() {
    let mut rng = SplitMix64::new(0xEC00_9381);
    let kp = EcvrfKeypair::from_seed(&[9u8; 32]);
    let alpha = b"STH_hash:fuzz-epoch";
    let (_, valid_proof) = kp.prove(alpha).unwrap();
    let valid_bytes = valid_proof.to_bytes();

    // Tamanhos inválidos (incl. 79 e 81 bytes)
    for bad_len in [0usize, 1, 32, 79, 81, 128, 256] {
        let bytes = rng.next_bytes(bad_len);
        assert!(EcvrfProof::from_bytes(&bytes).is_err());
    }

    // Escalar não-canônico (todos 0xFF >= L)
    let mut non_canon = valid_bytes;
    non_canon[48..80].fill(0xFF);
    assert!(EcvrfProof::from_bytes(&non_canon).is_err());

    // 500 bit-flips aleatórios sobre prova válida
    for _ in 0..500 {
        let mut mutated = valid_bytes;
        let pos = rng.next_usize(80);
        mutated[pos] ^= 1 + (rng.next_u64() as u8 % 255);
        if let Ok(p) = EcvrfProof::from_bytes(&mutated) {
            assert!(verify_ecvrf(&kp.public_key, alpha, &p).is_err());
        }
    }

    // Chave pública de ordem pequena (identidade) deve ser rejeitada
    let small_order_pk = CompressedEdwardsY::default();
    assert!(verify_ecvrf(&small_order_pk, alpha, &valid_proof).is_err());
}

#[test]
fn fuzz_ml_dsa_65_boundary_sizes_and_corrupted_hex() {
    let sk = SigningKey::<MlDsa65>::generate();
    let msg = b"AFiR canonical fuzz payload";
    let sig_hex = hex::encode(sk.sign(msg).encode());
    let pk_hex = hex::encode(sk.verifying_key().encode());

    // Tamanhos de fronteira (384 B legado, 3308 B, 3310 B, 1951 B, 1953 B)
    for bad_sig_bytes in [0usize, 384, 3308, 3310] {
        let bad = "a".repeat(bad_sig_bytes * 2);
        assert!(verify_ml_dsa_65(msg, &bad, &pk_hex).is_err());
    }
    for bad_pk_bytes in [0usize, 1951, 1953] {
        let bad = "a".repeat(bad_pk_bytes * 2);
        assert!(verify_ml_dsa_65(msg, &sig_hex, &bad).is_err());
    }
    // Hex inválido / ímpar
    assert!(verify_ml_dsa_65(msg, "zzz", &pk_hex).is_err());
    assert!(verify_ml_dsa_65(msg, &sig_hex[..sig_hex.len() - 1], &pk_hex).is_err());

    // 500 strings hex aleatórias
    let mut rng = SplitMix64::new(0xD5A6_5000);
    for _ in 0..500 {
        let sig_len = rng.next_usize(128);
        let pk_len = rng.next_usize(128);
        let rand_sig = rng.next_hex(sig_len);
        let rand_pk = rng.next_hex(pk_len);
        assert!(verify_ml_dsa_65(msg, &rand_sig, &rand_pk).is_err());
    }
}

#[test]
fn fuzz_zkp_tampered_proofs() {
    let lb = LegalBasisKnowledgeProof::prove(b"Lei 9.883/1999").unwrap();
    let mut lb_bad = lb.clone();
    lb_bad.z_r += Scalar::ONE;
    assert!(lb_bad.verify().is_err());

    let mut hd_bad = HitlDensityBoundProof::prove(2, 5).unwrap();
    hd_bad.bit_proofs.pop();
    assert!(hd_bad.verify().is_err());

    let mut hd_bad2 = HitlDensityBoundProof::prove(2, 5).unwrap();
    hd_bad2.bit_proofs[0].e0 += Scalar::ONE;
    assert!(hd_bad2.verify().is_err());
}

#[test]
fn fuzz_autonomy_state_fail_closed_on_invalid_floats() {
    let t = AutonomyThresholds::default();
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.01, 1.01] {
        let s = AutonomySignals {
            uncertainty: bad,
            impact: 0.1,
            irreversibility: 0.0,
            contestation: 0.0,
        };
        assert_eq!(compute_autonomy_state(s, true, true, &t), AutonomyState::SafeHalt);
    }

    let mut rng = SplitMix64::new(0xB02B_0202);
    for _ in 0..1_000 {
        let s = AutonomySignals {
            uncertainty: rng.next_f64_unit(),
            impact: rng.next_f64_unit(),
            irreversibility: rng.next_f64_unit(),
            contestation: rng.next_f64_unit(),
        };
        assert_eq!(compute_autonomy_state(s, false, true, &t), AutonomyState::SafeHalt);
        assert_eq!(compute_autonomy_state(s, true, false, &t), AutonomyState::SafeHalt);
    }
}

#[test]
fn fuzz_topology_monitor_random_sequences_preserve_invariants() {
    let mut rng = SplitMix64::new(0x71A0_0002);
    for _ in 0..500 {
        let mut m = TopologyMonitor::new(1);
        for _ in 0..40 {
            let req = if rng.next_bool() { "req1" } else { "req2" };
            let action = match rng.next_usize(10) {
                0 => Action::SubmitRequest {
                    intrusive: rng.next_bool(),
                    has_legal_grant: rng.next_bool(),
                    source_quarantined: rng.next_bool(),
                },
                1 => Action::AuthorizeCollection,
                2 => Action::BlockQuarantinedTool,
                3 => Action::RunInference,
                4 => Action::RedTeamCheck {
                    dissent: rng.next_bool(),
                    high_impact: rng.next_bool(),
                },
                5 => Action::EnterHitlGate,
                6 => Action::HitlApprove {
                    rationale_present: rng.next_bool(),
                    second_analyst_approved: rng.next_bool(),
                },
                7 => Action::CommitAfir,
                8 => Action::AuditReadMmr,
                _ => Action::TriggerGlobalSafeHalt,
            };
            let _ = m.check_transition(req, action);
            assert!(m.active_hitl.len() <= m.max_concurrent_hitl);
            assert!(m.audit_snapshot_len <= m.mmr_entries.len());
            assert!(m.mmr_length_matches_logged());
            assert!(m.no_interference());
        }
    }
}
