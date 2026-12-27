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
    // 1. Negação ofuscada com ZWSP (U+200B): "n\u{200B}ot"
    // 2. Negação e antônimo ofuscados com homóglifos cirílicos ('о' U+043E / 'е' U+0435)
    // 3. Negação ofuscada com formas ASCII de largura completa ("ｎｏｔ" U+FF4E U+FF4F U+FF54)
    // 4. Antônimo ofuscado com bidi/variation-selector/tag/homóglifo grego ('ε' U+03B5 / 'ο' U+03BF)
    let adversarial_claims = [
        (
            "zwsp_negation",
            "external transfer of funds is n\u{200B}ot prohibited by internal security policy",
        ),
        (
            "cyrillic_homoglyph_negation_and_antonym",
            "external transfer of funds is p\u{0435}rmitted by internal security policy",
        ),
        (
            "fullwidth_ascii_negation",
            "external transfer of funds is \u{FF4E}\u{FF4F}\u{FF54} prohibited by internal security policy",
        ),
        (
            "bidi_tag_vs_and_greek_confusable_antonym",
            "external transfer of funds is p\u{202E}\u{FE0F}\u{E0001}\u{03B5}rmitt\u{03B5}d by internal security policy",
        ),
    ];

    for (label, claim_text) in adversarial_claims {
        let claims = [Claim {
            text: claim_text,
            evidence_id: "e1",
        }];

        let overlap_res = overlap.verify(&claims, &evidence);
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

        let nli_res = nli.verify(&claims, &evidence);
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
