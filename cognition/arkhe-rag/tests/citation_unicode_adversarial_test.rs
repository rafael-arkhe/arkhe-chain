use arkhe_rag::citation::{
    CitationError, CitationVerifier, Claim, Evidence, NliEntailmentVerifier, NliLabel,
    OverlapVerifier,
};

/// Teste adversarial fail-closed em consumidor: se a remoção de caracteres invisíveis/bidi
/// ou a dobra de homóglifos cirílicos/gregos e formas ASCII fullwidth for removida do
/// normalizador compartilhado, todos os 4 casos abaixo voltam a retornar `Ok(())` e o teste falha.
#[test]
fn test_overlap_and_nli_reject_unicode_obfuscated_negation_and_antonyms() {
    let overlap = OverlapVerifier::default();
    let nli = NliEntailmentVerifier::default_pinned();

    let premise = "external transfer of funds is prohibited by internal security policy";
    let evidence = [Evidence {
        id: "e1",
        text: premise,
    }];

    // 4 vetores de evasão Unicode (sem alterar entidades maiúsculas, mantendo alta sobreposição lexical):
    // 1. Negação ofuscada com ZWSP (U+200B): "n\u{200B}ot" -> barrado na camada 0 (SuspiciousUnicodeObfuscation)
    // 2. Antônimo ofuscado com homóglifo cirílico ('е' U+0435) -> barrado na camada 0 (SuspiciousUnicodeObfuscation)
    // 3. Negação ofuscada com formas ASCII de largura completa ("ｎｏｔ" U+FF4E U+FF4F U+FF54) -> barrado pela normalização (SemanticContradiction)
    // 4. Antônimo ofuscado com bidi/variation-selector/tag/homóglifo grego ('ε' U+03B5) -> barrado na camada 0 (SuspiciousUnicodeObfuscation)
    let adversarial_claims = [
        (
            "zwsp_negation",
            "external transfer of funds is n\u{200B}ot prohibited by internal security policy",
            Some(0x200Bu32),
        ),
        (
            "cyrillic_homoglyph_negation_and_antonym",
            "external transfer of funds is p\u{0435}rmitted by internal security policy",
            Some(0x0435u32),
        ),
        (
            "fullwidth_ascii_negation",
            "external transfer of funds is \u{FF4E}\u{FF4F}\u{FF54} prohibited by internal security policy",
            None,
        ),
        (
            "bidi_tag_vs_and_greek_confusable_antonym",
            "external transfer of funds is p\u{202E}\u{FE0F}\u{E0001}\u{03B5}rmitt\u{03B5}d by internal security policy",
            Some(0x202Eu32),
        ),
    ];

    for (label, claim_text, expected_obfuscation_cp) in adversarial_claims {
        let claims = [Claim {
            text: claim_text,
            evidence_id: "e1",
        }];

        let overlap_res = overlap.verify(&claims, &evidence);
        let nli_res = nli.verify(&claims, &evidence);
        if let Some(cp) = expected_obfuscation_cp {
            assert_eq!(
                overlap_res,
                Err(CitationError::SuspiciousUnicodeObfuscation { codepoint: cp }),
                "OverlapVerifier deve rejeitar {label} como SuspiciousUnicodeObfuscation({cp:#X}), obteve {overlap_res:?}"
            );
            assert_eq!(
                nli_res,
                Err(CitationError::SuspiciousUnicodeObfuscation { codepoint: cp }),
                "NliEntailmentVerifier deve rejeitar {label} como SuspiciousUnicodeObfuscation({cp:#X}), obteve {nli_res:?}"
            );
        } else {
            assert!(
                matches!(
                    overlap_res,
                    Err(CitationError::SemanticContradiction {
                        verdict: NliLabel::Contradiction,
                        ..
                    })
                ),
                "OverlapVerifier deve rejeitar {label} como SemanticContradiction, obteve {overlap_res:?}"
            );
            assert!(
                matches!(
                    nli_res,
                    Err(CitationError::SemanticContradiction {
                        verdict: NliLabel::Contradiction,
                        ..
                    })
                ),
                "NliEntailmentVerifier deve rejeitar {label} como SemanticContradiction, obteve {nli_res:?}"
            );
        }

        let score = nli
            .score_pair(premise, claim_text)
            .expect("NLI score_pair deve executar para payload adversarial");
        assert_eq!(
            score.label,
            NliLabel::Contradiction,
            "NliEntailmentVerifier::score_pair deve classificar {label} como Contradiction, obteve {score:?}"
        );
    }
}
