//! Suíte de conformidade dos vetores dourados AACA-F0.1 executada em CI.

use arkhe_strict_json::{
    load_f01_golden_vectors, parse_json_str_no_duplicate_keys, parse_json_value_no_duplicate_keys,
    F01GoldenExpectation, StrictJsonError, DEFAULT_MAX_JSON_DEPTH,
};

#[test]
fn f01_golden_vectors_suite_passes_in_arkhe_chain() {
    let suite = load_f01_golden_vectors().expect("suíte de vetores dourados F0.1 válida");
    assert_eq!(
        suite.schema_version,
        "arkhe.strict_json.f01.golden_vectors.v1"
    );
    assert_eq!(suite.default_max_json_depth, DEFAULT_MAX_JSON_DEPTH);
    assert_eq!(DEFAULT_MAX_JSON_DEPTH, 32);
    assert!(!suite.vectors.is_empty());

    for vec in &suite.vectors {
        let res_bytes = parse_json_value_no_duplicate_keys(vec.input.as_bytes(), vec.max_depth);
        let res_str = parse_json_str_no_duplicate_keys(&vec.input, vec.max_depth);
        assert_eq!(
            res_bytes.is_ok(),
            res_str.is_ok(),
            "paridade slice vs str quebrada no vetor {}",
            vec.id
        );

        match vec.expected {
            F01GoldenExpectation::Ok => {
                assert!(
                    res_bytes.is_ok(),
                    "vetor {} ({}) deveria ser aceito, mas falhou: {:?}",
                    vec.id,
                    vec.description,
                    res_bytes.err()
                );
            }
            F01GoldenExpectation::DuplicateKey => {
                let err = res_bytes.expect_err(&format!(
                    "vetor {} ({}) deveria rejeitar chave duplicada/NFC",
                    vec.id, vec.description
                ));
                match err {
                    StrictJsonError::DuplicateKey { key } => {
                        if let Some(expected_key) = &vec.expected_key {
                            assert_eq!(
                                &key, expected_key,
                                "chave NFC divergente no vetor {}",
                                vec.id
                            );
                        }
                    }
                    other => panic!("vetor {} esperava DuplicateKey, obteve {other:?}", vec.id),
                }
            }
            F01GoldenExpectation::MaxDepthExceeded => {
                let err = res_bytes.expect_err(&format!(
                    "vetor {} ({}) deveria rejeitar profundidade excedida",
                    vec.id, vec.description
                ));
                assert_eq!(
                    err,
                    StrictJsonError::MaxDepthExceeded {
                        max_depth: vec.max_depth
                    },
                    "vetor {} esperava MaxDepthExceeded({})",
                    vec.id,
                    vec.max_depth
                );
            }
            F01GoldenExpectation::TrailingData => {
                let err = res_bytes.expect_err(&format!(
                    "vetor {} ({}) deveria rejeitar TrailingData",
                    vec.id, vec.description
                ));
                assert!(
                    matches!(err, StrictJsonError::TrailingData(_)),
                    "vetor {} esperava TrailingData, obteve {err:?}",
                    vec.id
                );
            }
            F01GoldenExpectation::Syntax => {
                let err = res_bytes.expect_err(&format!(
                    "vetor {} ({}) deveria rejeitar erro de sintaxe",
                    vec.id, vec.description
                ));
                assert!(
                    matches!(err, StrictJsonError::Syntax(_)),
                    "vetor {} esperava Syntax, obteve {err:?}",
                    vec.id
                );
            }
        }
    }
}
