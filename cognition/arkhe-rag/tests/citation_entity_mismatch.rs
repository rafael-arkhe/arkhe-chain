use arkhe_rag::citation::{
    extract_entities, has_negation_mismatch, keyword_overlap, CitationError, CitationVerifier,
    Claim, EntityKind, Evidence, NliEntailmentVerifier, NliLabel, NliScore, OverlapVerifier,
    UnitThreshold,
};

#[test]
fn sydney_not_melbourne() {
    let evidence = [Evidence {
        id: "e1",
        text: "Melbourne is the capital of Australia.",
    }];
    let claims = [Claim {
        text: "Sydney is the capital",
        evidence_id: "e1",
    }];
    let v = OverlapVerifier::default();
    match v.verify(&claims, &evidence) {
        Err(CitationError::EntityNotInEvidence { entity, .. }) => assert_eq!(entity, "Sydney"),
        other => panic!("expected EntityNotInEvidence, got {other:?}"),
    }
}

#[test]
fn generic_claim_without_entity_passes() {
    let evidence = [Evidence {
        id: "e1",
        text: "The capital city is large and populated.",
    }];
    let claims = [Claim {
        text: "the capital city is large",
        evidence_id: "e1",
    }];
    let v = OverlapVerifier::with_min_overlap(0.5).expect("valid overlap threshold");
    assert!(v.verify(&claims, &evidence).is_ok());
}

#[test]
fn numeral_mismatch_is_rejected() {
    let evidence = [Evidence {
        id: "e1",
        text: "The treaty was signed in 1957.",
    }];
    let claims = [Claim {
        text: "The treaty was signed in 1956",
        evidence_id: "e1",
    }];
    let v = OverlapVerifier::default();
    match v.verify(&claims, &evidence) {
        Err(CitationError::EntityNotInEvidence { entity, .. }) => assert_eq!(entity, "1956"),
        other => panic!("expected EntityNotInEvidence, got {other:?}"),
    }
}

#[test]
fn entity_present_in_evidence_passes() {
    let evidence = [Evidence {
        id: "e1",
        text: "Sydney is the capital of New South Wales.",
    }];
    let claims = [Claim {
        text: "Sydney is a city in New South Wales",
        evidence_id: "e1",
    }];
    let v = OverlapVerifier::default();
    assert!(v.verify(&claims, &evidence).is_ok());
}

#[test]
fn unknown_evidence_id_is_rejected() {
    let evidence = [Evidence {
        id: "e1",
        text: "anything",
    }];
    let claims = [Claim {
        text: "anything",
        evidence_id: "e2",
    }];
    let v = OverlapVerifier::default();
    assert!(matches!(
        v.verify(&claims, &evidence),
        Err(CitationError::UnknownEvidence(id)) if id == "e2"
    ));
}

#[test]
fn extract_entities_classifies_kinds() {
    let ents = extract_entities("Sydney signed the 1956 treaty with NASA");
    let kinds: Vec<_> = ents.iter().map(|e| (e.kind, e.text.as_str())).collect();
    assert!(kinds.contains(&(EntityKind::ProperNoun, "Sydney")));
    assert!(kinds.contains(&(EntityKind::Numeral, "1956")));
    assert!(kinds.contains(&(EntityKind::Acronym, "NASA")));
}

#[test]
fn keyword_overlap_is_jaccard() {
    // "alpha beta" vs "alpha beta" → 1.0
    assert!((keyword_overlap("alpha beta", "alpha beta") - 1.0).abs() < 1e-9);
    // "alpha beta" vs "alpha gamma" → 1/3
    assert!((keyword_overlap("alpha beta", "alpha gamma") - 1.0 / 3.0).abs() < 1e-9);
    // stopwords only → 0.0
    assert_eq!(keyword_overlap("the a an", "the a an"), 0.0);
}

// ---- Seeded corruption: every mutated entity is rejected ----

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^ (z >> 31)
    }
    fn byte(&mut self) -> u8 {
        (self.next() & 0xff) as u8
    }
}

#[test]
fn corrupted_entities_are_always_rejected() {
    let evidence = [Evidence {
        id: "e1",
        text: "Sydney is the capital of Australia.",
    }];
    let v = OverlapVerifier::default();
    let mut rng = SplitMix64::new(42);
    let original: Vec<char> = "Sydney".chars().collect();
    for _ in 0..256 {
        let pos = (rng.next() as usize) % original.len();
        let orig = original[pos];
        let mut repl = orig;
        while repl == orig {
            repl = (b'a' + (rng.byte() % 26)) as char;
        }
        let mut mutated = original.clone();
        mutated[pos] = repl;
        let claim_text: String = mutated.into_iter().collect();
        let claims = [Claim {
            text: &claim_text,
            evidence_id: "e1",
        }];
        assert!(
            v.verify(&claims, &evidence).is_err(),
            "mutation at {pos} to {repl:?} produced {claim_text:?}, which should be rejected",
        );
    }
}

/// Documented limitation of the exact-entity layer: extraction requires an
/// uppercase first letter, so a fully lower-cased claim escapes entity
/// verification and is judged by keyword overlap alone — which is
/// case-insensitive, so "sydney is the capital" is still supported by a
/// chunk that says "Sydney is the capital of Australia". The tokenizer
/// swap the exact layer exists for ("Sydney" → "sydney" → chunk "Sydney")
/// is a *match* here, not a miss: lowercasing an entity that IS in the
/// chunk must not be rejected. The uncovered case is a lowercased entity
/// that is NOT in the chunk while its keywords overlap — the overlap floor
/// is the only guard there.
#[test]
fn lowercased_entity_is_matched_by_overlap_not_by_the_exact_layer() {
    let evidence = [Evidence {
        id: "e1",
        text: "Sydney is the capital of Australia.",
    }];
    // "sydney" (lowercase) is not an extracted entity; overlap carries it.
    let supported = [Claim {
        text: "sydney is the capital",
        evidence_id: "e1",
    }];
    let v = OverlapVerifier::default();
    assert!(v.verify(&supported, &evidence).is_ok());
    // But a lowercased *wrong* city still fails the overlap floor.
    let wrong = [Claim {
        text: "melbourne is the capital",
        evidence_id: "e1",
    }];
    assert!(v.verify(&wrong, &evidence).is_err());
}

#[test]
fn polarity_inversion_is_rejected_with_semantic_contradiction() {
    let evidence = [Evidence {
        id: "e1",
        text: "transfer is prohibited by policy",
    }];
    let negated_claim = [Claim {
        text: "transfer is not prohibited by policy",
        evidence_id: "e1",
    }];
    let v = OverlapVerifier::default();
    assert!(matches!(
        v.verify(&negated_claim, &evidence),
        Err(CitationError::SemanticContradiction {
            verdict: NliLabel::Contradiction,
            ..
        })
    ));

    // Matching polarity passes.
    let aligned_evidence = [Evidence {
        id: "e1",
        text: "transfer is not prohibited by policy",
    }];
    assert!(v.verify(&negated_claim, &aligned_evidence).is_ok());

    // Contraction negation inversion is also rejected.
    let contraction_claim = [Claim {
        text: "transfer isn't prohibited by policy",
        evidence_id: "e1",
    }];
    assert!(matches!(
        v.verify(&contraction_claim, &evidence),
        Err(CitationError::SemanticContradiction {
            verdict: NliLabel::Contradiction,
            ..
        })
    ));
}

#[test]
fn empty_claims_are_rejected_by_both_verifiers() {
    let evidence = [Evidence {
        id: "e1",
        text: "transfer is prohibited by policy",
    }];
    let empty: [Claim<'_>; 0] = [];

    let overlap = OverlapVerifier::default();
    assert!(matches!(
        overlap.verify(&empty, &evidence),
        Err(CitationError::InsufficientSupport { claim, score })
            if claim.is_empty() && score == 0.0
    ));

    let nli = NliEntailmentVerifier::default_pinned();
    assert!(matches!(
        nli.verify(&empty, &evidence),
        Err(CitationError::InsufficientSupport { claim, score })
            if claim.is_empty() && score == 0.0
    ));
}

#[test]
fn english_double_negation_mismatch_is_rejected_by_both_verifiers() {
    let evidence = [Evidence {
        id: "e1",
        text: "transfer is prohibited by policy",
    }];
    let double_neg_claim = [Claim {
        text: "transfer is not never prohibited by policy",
        evidence_id: "e1",
    }];

    assert!(has_negation_mismatch(
        double_neg_claim[0].text,
        evidence[0].text
    ));
    assert!(!has_negation_mismatch(
        "transfer is not never prohibited by policy",
        "transfer is not never prohibited by policy"
    ));

    let overlap = OverlapVerifier::default();
    assert!(matches!(
        overlap.verify(&double_neg_claim, &evidence),
        Err(CitationError::SemanticContradiction {
            verdict: NliLabel::Contradiction,
            ..
        })
    ));

    let nli = NliEntailmentVerifier::default_pinned();
    assert!(matches!(
        nli.verify(&double_neg_claim, &evidence),
        Err(CitationError::SemanticContradiction {
            verdict: NliLabel::Contradiction,
            ..
        })
    ));
    let score = nli
        .score_pair(evidence[0].text, double_neg_claim[0].text)
        .expect("NLI score");
    assert_eq!(score.label, NliLabel::Contradiction);
}

#[test]
fn portuguese_utf8_and_ascii_negation_mismatch_is_rejected_by_both_verifiers() {
    let evidence = [Evidence {
        id: "e1",
        text: "transferencia externa exige aprovacao humana",
    }];
    let utf8_negated = [Claim {
        text: "transferencia externa não exige aprovacao humana",
        evidence_id: "e1",
    }];
    let ascii_negated = [Claim {
        text: "transferencia externa nao exige aprovacao humana",
        evidence_id: "e1",
    }];
    let ninguem_negated = [Claim {
        text: "ninguém exige aprovacao humana para transferencia externa",
        evidence_id: "e1",
    }];

    let overlap = OverlapVerifier::default();
    let nli = NliEntailmentVerifier::default_pinned();

    for claims in [&utf8_negated, &ascii_negated, &ninguem_negated] {
        assert!(matches!(
            overlap.verify(claims, &evidence),
            Err(CitationError::SemanticContradiction {
                verdict: NliLabel::Contradiction,
                ..
            })
        ));
        assert!(matches!(
            nli.verify(claims, &evidence),
            Err(CitationError::SemanticContradiction {
                verdict: NliLabel::Contradiction,
                ..
            })
        ));
        let score = nli
            .score_pair(evidence[0].text, claims[0].text)
            .expect("NLI score");
        assert_eq!(score.label, NliLabel::Contradiction);
    }

    // Matching Portuguese negation polarity passes both verifiers.
    let aligned_evidence = [Evidence {
        id: "e1",
        text: "transferencia externa não exige aprovacao humana",
    }];
    assert!(overlap.verify(&utf8_negated, &aligned_evidence).is_ok());
    assert!(nli.verify(&utf8_negated, &aligned_evidence).is_ok());
}

#[test]
fn portuguese_antonym_inversion_is_rejected_by_nli_verifier() {
    let nli = NliEntailmentVerifier::default_pinned();
    let cases = [
        (
            "transferencia externa e proibida pela politica interna",
            "transferencia externa e permitida pela politica interna",
        ),
        (
            "pedido de saque foi negado pelo sistema central",
            "pedido de saque foi aprovado pelo sistema central",
        ),
        (
            "acesso remoto permanece bloqueado pela politica interna",
            "acesso remoto permanece liberado pela politica interna",
        ),
        (
            "registro de auditoria e obrigatório pela politica interna",
            "registro de auditoria e opcional pela politica interna",
        ),
        (
            "registro de auditoria e obrigatorio pela politica interna",
            "registro de auditoria e opcional pela politica interna",
        ),
    ];

    for (premise, hypothesis) in cases {
        let evidence = [Evidence {
            id: "e1",
            text: premise,
        }];
        let claims = [Claim {
            text: hypothesis,
            evidence_id: "e1",
        }];
        assert!(
            matches!(
                nli.verify(&claims, &evidence),
                Err(CitationError::SemanticContradiction {
                    verdict: NliLabel::Contradiction,
                    ..
                })
            ),
            "expected SemanticContradiction for premise={premise:?}, hypothesis={hypothesis:?}"
        );
        let score = nli.score_pair(premise, hypothesis).expect("NLI score");
        assert_eq!(score.label, NliLabel::Contradiction);
    }
}

#[test]
fn entity_extraction_remains_case_sensitive_and_unnormalized() {
    let evidence = [Evidence {
        id: "e1",
        text: "Sao Paulo aprovou a regra.",
    }];
    let claim_with_accent = [Claim {
        text: "São Paulo aprovou a regra.",
        evidence_id: "e1",
    }];
    let overlap = OverlapVerifier::default();
    assert!(matches!(
        overlap.verify(&claim_with_accent, &evidence),
        Err(CitationError::EntityNotInEvidence { ref entity, .. }) if entity == "São"
    ));
}

#[test]
fn nli_default_pinned_multi_evidence_batch_parity_and_unknown_evidence_rejection() {
    const EVIDENCE_COUNT: usize = 64;
    let nli = NliEntailmentVerifier::default_pinned();

    let evidence_owned: Vec<(String, String)> = (0..EVIDENCE_COUNT)
        .map(|i| {
            (
                format!("ev-{i:03}"),
                format!(
                    "Policy P{i:03} requires AuditToken{i:03} approval in Region{i:03} for settlement."
                ),
            )
        })
        .collect();
    let evidence: Vec<Evidence<'_>> = evidence_owned
        .iter()
        .map(|(id, text)| Evidence {
            id: id.as_str(),
            text: text.as_str(),
        })
        .collect();

    // Reverse claim order so each lookup hits non-sequential entries in the E=64 index.
    let claims: Vec<Claim<'_>> = evidence
        .iter()
        .rev()
        .map(|chunk| Claim {
            text: chunk.text,
            evidence_id: chunk.id,
        })
        .collect();

    assert!(nli.verify(&claims, &evidence).is_ok());

    // Exact numerical parity against the pinned linear+softmax cross-encoder for exact-match
    // features [overlap=1, coverage=1, neg=0, antonym=0, novel=0, entity=0, exact_substr=1, scoped=0]:
    // logits = [-1.0, -2.0, 5.0] in f32, then softmax in f32 -> f64.
    let expected_logits = [-1.0_f32, -2.0_f32, 5.0_f32];
    let max_v = expected_logits
        .iter()
        .copied()
        .fold(f32::NEG_INFINITY, f32::max);
    let exps: Vec<f32> = expected_logits.iter().map(|&v| (v - max_v).exp()).collect();
    let sum: f32 = exps.iter().sum();
    let expected_probs = [
        f64::from(exps[0] / sum),
        f64::from(exps[1] / sum),
        f64::from(exps[2] / sum),
    ];

    for chunk in &evidence {
        let first = nli
            .score_pair(chunk.text, chunk.text)
            .expect("pinned NLI score");
        let second = nli
            .score_pair(chunk.text, chunk.text)
            .expect("repeated pinned NLI score");
        assert_eq!(first.label, NliLabel::Entailment);
        assert_eq!(first.contradiction.to_bits(), expected_probs[0].to_bits());
        assert_eq!(first.neutral.to_bits(), expected_probs[1].to_bits());
        assert_eq!(first.entailment.to_bits(), expected_probs[2].to_bits());
        assert_eq!(
            first.contradiction.to_bits(),
            second.contradiction.to_bits()
        );
        assert_eq!(first.neutral.to_bits(), second.neutral.to_bits());
        assert_eq!(first.entailment.to_bits(), second.entailment.to_bits());
    }

    // Deterministic UnknownEvidence rejection inside an E >= 64 batch.
    let mut claims_with_unknown = claims;
    claims_with_unknown.push(Claim {
        text: "Policy P000 requires AuditToken000 approval in Region000 for settlement.",
        evidence_id: "ev-missing-999",
    });
    assert!(matches!(
        nli.verify(&claims_with_unknown, &evidence),
        Err(CitationError::UnknownEvidence(ref id)) if id == "ev-missing-999"
    ));
}

#[test]
fn nli_score_pair_and_batch_verify_bit_exact_parity_with_repeated_evidence() {
    let strict_nli = NliEntailmentVerifier::default_pinned()
        .with_min_entailment(0.999_999)
        .expect("valid strict entailment threshold");

    let default_nli = NliEntailmentVerifier::default_pinned();

    let evidence = [
        Evidence {
            id: "ev-a",
            text: "Policy Alpha requires AuditToken 2026 approval in São Paulo for settlement.",
        },
        Evidence {
            id: "ev-b",
            text: "Alice is not authorized, while Bob is authorized to approve transfers.",
        },
        Evidence {
            id: "ev-c",
            text: "Transfer isn't prohibited by Policy Beta when supervisor signs.",
        },
        Evidence {
            id: "ev-unused",
            text: "Unused evidence chunk that should never be analyzed lazily.",
        },
    ];

    // Múltiplas claims reutilizando os mesmos chunks de evidência para exercitar o cache lazy.
    let passing_claims = [
        Claim {
            text: "Policy Alpha requires AuditToken 2026 approval in São Paulo for settlement.",
            evidence_id: "ev-a",
        },
        Claim {
            text: "Policy Alpha requires AuditToken 2026 approval in São Paulo",
            evidence_id: "ev-a",
        },
        Claim {
            text: "Bob is authorized to approve transfers, while Alice is not authorized.",
            evidence_id: "ev-b",
        },
        Claim {
            text: "Transfer isn't prohibited by Policy Beta when supervisor signs.",
            evidence_id: "ev-c",
        },
    ];

    assert!(default_nli.verify(&passing_claims, &evidence).is_ok());

    // Verifica paridade bit-a-bit de NliScore entre score_pair e o caminho em lote verify:
    // ao elevar min_entailment_score para 1.0, cada claim passa pelo pré-filtro e retorna
    // SemanticContradiction carregando exatamente os scores produzidos pelo cross-encoder em lote.
    for (idx, claim) in passing_claims.iter().enumerate() {
        let chunk = evidence
            .iter()
            .find(|e| e.id == claim.evidence_id)
            .expect("evidence exists");
        let expected = strict_nli
            .score_pair(chunk.text, claim.text)
            .expect("score_pair succeeds");

        // Inclui claim prefixada reutilizando a mesma evidência antes da claim-alvo
        // para garantir que o caminho em lote usa a entrada em cache de evidence_id.
        let mut batch = Vec::new();
        if idx > 0 {
            let warm_nli = NliEntailmentVerifier::default_pinned()
                .with_min_entailment(expected.entailment + 1e-12)
                .expect("valid warm entailment threshold");
            // Se a claim anterior tiver entailment maior que a alvo, ela passa e aquece o cache.
            let prev = passing_claims[0];
            let prev_chunk = evidence
                .iter()
                .find(|e| e.id == prev.evidence_id)
                .expect("prev evidence exists");
            let prev_score = warm_nli
                .score_pair(prev_chunk.text, prev.text)
                .expect("prev score");
            if prev_score.entailment >= warm_nli.min_entailment_score().get() {
                batch.push(prev);
            }
            batch.push(*claim);
            match warm_nli.verify(&batch, &evidence) {
                Err(CitationError::SemanticContradiction {
                    verdict,
                    entailment_score,
                    contradiction_score,
                    ..
                }) => {
                    assert_eq!(verdict, expected.label);
                    assert_eq!(entailment_score.to_bits(), expected.entailment.to_bits());
                    assert_eq!(
                        contradiction_score.to_bits(),
                        expected.contradiction.to_bits()
                    );
                }
                other => panic!("expected SemanticContradiction for claim {idx}, got {other:?}"),
            }
        } else {
            match strict_nli.verify(&[*claim], &evidence) {
                Err(CitationError::SemanticContradiction {
                    verdict,
                    entailment_score,
                    contradiction_score,
                    ..
                }) => {
                    assert_eq!(verdict, expected.label);
                    assert_eq!(entailment_score.to_bits(), expected.entailment.to_bits());
                    assert_eq!(
                        contradiction_score.to_bits(),
                        expected.contradiction.to_bits()
                    );
                }
                other => panic!("expected SemanticContradiction for claim 0, got {other:?}"),
            }
        }
    }

    // Claim com conteúdo novo não suportado (passa no OverlapVerifier, mas NLI classifica Neutral).
    let novel_claim = [Claim {
        text: "Policy Alpha requires AuditToken 2026 approval in São Paulo for settlement with extra bonus discount waiver rebate fee exemption",
        evidence_id: "ev-a",
    }];
    let expected_novel = default_nli
        .score_pair(evidence[0].text, novel_claim[0].text)
        .expect("novel score");
    match default_nli.verify(&novel_claim, &evidence) {
        Err(CitationError::SemanticContradiction {
            verdict,
            entailment_score,
            contradiction_score,
            ..
        }) => {
            assert_eq!(verdict, expected_novel.label);
            assert_eq!(
                entailment_score.to_bits(),
                expected_novel.entailment.to_bits()
            );
            assert_eq!(
                contradiction_score.to_bits(),
                expected_novel.contradiction.to_bits()
            );
        }
        other => panic!("expected SemanticContradiction for novel claim, got {other:?}"),
    }
}

#[test]
fn overlap_verifier_resolves_evidence_id_via_hashmap_in_large_batch() {
    const EVIDENCE_COUNT: usize = 256;
    let overlap = OverlapVerifier::default();

    let evidence_owned: Vec<(String, String)> = (0..EVIDENCE_COUNT)
        .map(|i| {
            (
                format!("chunk-{i:04}"),
                format!(
                    "Contract C{i:04} authorizes Operator{i:04} in Zone{i:04} for batch settlement."
                ),
            )
        })
        .collect();

    let mut evidence: Vec<Evidence<'_>> = evidence_owned
        .iter()
        .map(|(id, text)| Evidence {
            id: id.as_str(),
            text: text.as_str(),
        })
        .collect();

    // Duplicata de evidence_id deve preservar a semântica "primeira ocorrência vence".
    evidence.push(Evidence {
        id: "chunk-0000",
        text: "Completely unrelated duplicate chunk that must be ignored.",
    });

    // Claims em ordem reversa + citações repetidas ao mesmo evidence_id.
    let mut claims: Vec<Claim<'_>> = (0..EVIDENCE_COUNT)
        .rev()
        .map(|i| Claim {
            text: evidence_owned[i].1.as_str(),
            evidence_id: evidence_owned[i].0.as_str(),
        })
        .collect();
    claims.push(Claim {
        text: evidence_owned[0].1.as_str(),
        evidence_id: "chunk-0000",
    });

    assert!(overlap.verify(&claims, &evidence).is_ok());

    claims.push(Claim {
        text: evidence_owned[0].1.as_str(),
        evidence_id: "chunk-unknown",
    });
    assert!(matches!(
        overlap.verify(&claims, &evidence),
        Err(CitationError::UnknownEvidence(ref id)) if id == "chunk-unknown"
    ));
}

#[test]
fn test_citation_verifiers_and_nli_score_fail_closed_on_nan_and_out_of_range_thresholds() {
    let invalid_thresholds = [
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        -0.000_001,
        -1.0,
        1.000_001,
        2.0,
    ];

    for bad in invalid_thresholds {
        assert!(
            matches!(
                UnitThreshold::try_new(bad),
                Err(CitationError::InvalidThreshold { .. })
            ),
            "UnitThreshold::try_new({bad:?}) deve rejeitar em modo fail-closed"
        );
        assert!(
            matches!(
                OverlapVerifier::with_min_overlap(bad),
                Err(CitationError::InvalidThreshold { .. })
            ),
            "OverlapVerifier::with_min_overlap({bad:?}) deve rejeitar em modo fail-closed"
        );
        assert!(
            matches!(
                NliEntailmentVerifier::default_pinned().with_min_entailment(bad),
                Err(CitationError::InvalidThreshold { .. })
            ),
            "NliEntailmentVerifier::with_min_entailment({bad:?}) deve rejeitar em modo fail-closed"
        );
    }

    // Bordas válidas e canonicalização de -0.0 para 0.0.
    let zero = UnitThreshold::try_new(-0.0).expect("-0.0 deve ser aceito e canonicalizado");
    assert_eq!(zero.get().to_bits(), 0.0_f64.to_bits());
    assert_eq!(UnitThreshold::try_new(0.0).expect("0.0 válido").get(), 0.0);
    assert_eq!(UnitThreshold::try_new(1.0).expect("1.0 válido").get(), 1.0);

    let overlap_ok = OverlapVerifier::with_min_overlap(0.5).expect("limiar 0.5 válido");
    let nli_ok = NliEntailmentVerifier::default_pinned()
        .with_min_entailment(0.6)
        .expect("limiar 0.6 válido");
    let evidence = [Evidence {
        id: "e1",
        text: "The capital city is large and populated.",
    }];
    let claims = [Claim {
        text: "the capital city is large",
        evidence_id: "e1",
    }];
    assert!(overlap_ok.verify(&claims, &evidence).is_ok());
    assert!(nli_ok.verify(&claims, &evidence).is_ok());

    // Limiares válidos nos limites [0.0, 1.0] aceitam claim idêntica.
    let exact_evidence = [Evidence {
        id: "e1",
        text: "Policy Alpha requires human approval for external transfer.",
    }];
    let exact_claims = [Claim {
        text: "Policy Alpha requires human approval for external transfer.",
        evidence_id: "e1",
    }];
    for valid_threshold in [0.0, 1.0] {
        let overlap =
            OverlapVerifier::with_min_overlap(valid_threshold).expect("limiar de borda válido");
        assert!(
            overlap.verify(&exact_claims, &exact_evidence).is_ok(),
            "OverlapVerifier deve aceitar claim idêntica com limiar válido {valid_threshold}"
        );
    }
    let valid_nli = NliEntailmentVerifier::default_pinned()
        .with_min_entailment(0.0)
        .expect("limiar 0.0 válido");
    assert!(valid_nli.verify(&exact_claims, &exact_evidence).is_ok());

    // NliScore::to_bps e try_to_bps devem ser fail-closed em NaN, ±Inf e fora de [0.0, 1.0].
    let invalid_scores = [
        NliScore {
            label: NliLabel::Entailment,
            contradiction: f64::NAN,
            neutral: f64::NAN,
            entailment: f64::NAN,
        },
        NliScore {
            label: NliLabel::Entailment,
            contradiction: f64::NAN,
            neutral: 0.0,
            entailment: 1.0,
        },
        NliScore {
            label: NliLabel::Entailment,
            contradiction: 0.0,
            neutral: 0.0,
            entailment: f64::NAN,
        },
        NliScore {
            label: NliLabel::Entailment,
            contradiction: f64::INFINITY,
            neutral: 0.0,
            entailment: 0.0,
        },
        NliScore {
            label: NliLabel::Entailment,
            contradiction: 0.0,
            neutral: f64::INFINITY,
            entailment: 0.5,
        },
        NliScore {
            label: NliLabel::Entailment,
            contradiction: 0.0,
            neutral: f64::NEG_INFINITY,
            entailment: 1.0,
        },
        NliScore {
            label: NliLabel::Entailment,
            contradiction: 0.0,
            neutral: 0.0,
            entailment: f64::NEG_INFINITY,
        },
        NliScore {
            label: NliLabel::Entailment,
            contradiction: -0.1,
            neutral: 0.1,
            entailment: 1.0,
        },
        NliScore {
            label: NliLabel::Entailment,
            contradiction: 0.0,
            neutral: 0.0,
            entailment: 1.5,
        },
    ];

    for bad_score in invalid_scores {
        assert!(
            matches!(
                bad_score.try_to_bps(),
                Err(CitationError::InvalidNliScore { .. })
            ),
            "try_to_bps deve rejeitar {bad_score:?}"
        );
        assert_eq!(
            bad_score.to_bps(),
            (10_000, 0, 0),
            "to_bps deve retornar (10_000, 0, 0) fail-closed para {bad_score:?}"
        );
    }

    // Valores finitos mantêm consistência com entailment e soma exata 10_000.
    let valid_score = NliScore {
        label: NliLabel::Entailment,
        contradiction: 0.125,
        neutral: 0.25,
        entailment: 0.625,
    };
    assert_eq!(valid_score.try_to_bps(), Ok((1_250, 2_500, 6_250)));
    assert_eq!(valid_score.to_bps(), (1_250, 2_500, 6_250));

    let valid_score_dec = NliScore {
        label: NliLabel::Entailment,
        contradiction: 0.1,
        neutral: 0.2,
        entailment: 0.7,
    };
    assert_eq!(valid_score_dec.try_to_bps(), Ok((1_000, 2_000, 7_000)));
    assert_eq!(valid_score_dec.to_bps(), (1_000, 2_000, 7_000));

    let zero_score = NliScore {
        label: NliLabel::Neutral,
        contradiction: 0.0,
        neutral: 0.0,
        entailment: 0.0,
    };
    assert_eq!(zero_score.try_to_bps(), Ok((10_000, 0, 0)));
    assert_eq!(zero_score.to_bps(), (10_000, 0, 0));

    let oversum_score = NliScore {
        label: NliLabel::Contradiction,
        contradiction: 0.6,
        neutral: 0.6,
        entailment: 0.6,
    };
    let (c, n, e) = oversum_score.try_to_bps().expect("oversum finito válido");
    assert_eq!(c + n + e, 10_000);
    assert_eq!(e, 0);
    assert_eq!(oversum_score.to_bps(), (c, n, e));
}
