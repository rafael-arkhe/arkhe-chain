#[cfg(all(
    any(feature = "full", feature = "f02-verifier"),
    not(target_arch = "wasm32")
))]
pub mod aaca_f02_verifier;
#[cfg(feature = "full")]
pub mod absence;
#[cfg(any(feature = "full", feature = "kernel-verifier"))]
pub mod action_proof;
#[cfg(feature = "full")]
pub mod afir;
pub mod agi_invariants;
pub mod agi_params;
#[cfg(feature = "full")]
pub mod aid;
#[cfg(feature = "full")]
pub mod anchor_attestation;
#[cfg(feature = "full")]
pub mod attestation;
#[cfg(any(
    feature = "full",
    feature = "kernel-verifier",
    feature = "belief-state"
))]
pub mod belief_state;
#[cfg(any(feature = "full", feature = "kernel-verifier"))]
pub mod budget_pco;
#[cfg(any(feature = "full", feature = "wasm-verifier"))]
pub mod c2pa;
#[cfg(any(
    feature = "full",
    feature = "wasm-verifier",
    feature = "kernel-verifier"
))]
pub mod cbor;
#[cfg(feature = "full")]
pub mod custody;
#[cfg(feature = "full")]
pub mod entitlement;
#[cfg(any(
    feature = "full",
    feature = "wasm-verifier",
    feature = "kernel-verifier"
))]
pub mod error;
#[cfg(feature = "full")]
pub mod eth_sig_pilot;
#[cfg(feature = "full")]
pub mod federation;
#[cfg(any(feature = "full", feature = "wasm-verifier"))]
pub mod gguf;
#[cfg(any(feature = "full", feature = "wasm-verifier"))]
pub mod gov;
#[cfg(any(feature = "full", feature = "wasm-verifier"))]
pub mod gov_lifecycle;
#[cfg(any(
    feature = "full",
    feature = "wasm-verifier",
    feature = "kernel-verifier"
))]
pub mod hash;
#[cfg(any(feature = "full", feature = "kernel-verifier"))]
pub mod lean4_refinement;
#[cfg(any(feature = "full", feature = "kernel-verifier"))]
pub mod license;
#[cfg(any(feature = "full", feature = "kernel-verifier"))]
pub mod license_pco;
#[cfg(feature = "full")]
pub mod memo_reconciliation;
#[cfg(any(
    feature = "full",
    feature = "wasm-verifier",
    feature = "kernel-verifier"
))]
pub mod mmr;
#[cfg(feature = "full")]
pub mod ots;
#[cfg(any(feature = "full", feature = "kernel-verifier"))]
pub mod output_proof;
#[cfg(any(feature = "full", feature = "kernel-verifier"))]
pub mod payment;
#[cfg(feature = "full")]
pub mod pipeline_receipt;
#[cfg(any(
    feature = "full",
    feature = "wasm-verifier",
    feature = "kernel-verifier"
))]
pub mod policy;
#[cfg(feature = "full")]
pub mod pqc;
#[cfg(feature = "full")]
pub mod provenance_broker;
#[cfg(any(
    feature = "full",
    feature = "wasm-verifier",
    feature = "kernel-verifier"
))]
pub mod quantum_envelope;
#[cfg(any(feature = "full", feature = "kernel-verifier"))]
pub mod rbb;
#[cfg(feature = "full")]
pub mod reconciliation;
#[cfg(feature = "full")]
pub mod release;
#[cfg(feature = "full")]
pub mod release_keyset;
#[cfg(feature = "full")]
pub mod rfc3161;
#[cfg(feature = "full")]
pub mod rfc9421;
#[cfg(any(feature = "full", feature = "wasm-verifier"))]
pub mod ruvector;
#[cfg(feature = "full")]
pub use ruvector::rvf;
pub mod rvf_codec;
#[cfg(any(feature = "full", feature = "wasm-verifier"))]
pub use ruvector::rvqs;
#[cfg(feature = "full")]
pub mod snapshot_checkpoint;
#[cfg(feature = "full")]
pub mod solana_swap;
#[cfg(any(feature = "full", feature = "kernel-verifier"))]
pub mod spdx_tee;
#[cfg(any(feature = "full", feature = "kernel-verifier"))]
pub mod spdx_zk;
#[cfg(feature = "full")]
pub mod swap_guard_program;
#[cfg(feature = "full")]
pub mod tee_attestation;
#[cfg(feature = "full")]
pub mod types;
#[cfg(feature = "full")]
pub mod verification;
#[cfg(feature = "full")]
pub mod zkagent;

#[cfg(any(
    feature = "full",
    feature = "wasm-verifier",
    feature = "kernel-verifier",
    feature = "f02-verifier"
))]
pub use arkhe_strict_json as strict_json;

#[cfg(any(
    feature = "full",
    feature = "wasm-verifier",
    feature = "kernel-verifier",
    feature = "f02-verifier"
))]
pub use arkhe_strict_json::{StrictJsonError, DEFAULT_MAX_JSON_DEPTH};

/// Erro retornado pelo parser JSON estrito sem chaves duplicadas (AACA-F0.1).
#[cfg(any(
    feature = "full",
    feature = "wasm-verifier",
    feature = "kernel-verifier"
))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StrictJsonParseError {
    DuplicateKey(String),
    MaxDepthExceeded { max_depth: usize },
    TrailingData(String),
    Syntax(String),
}

#[cfg(any(
    feature = "full",
    feature = "wasm-verifier",
    feature = "kernel-verifier"
))]
impl std::fmt::Display for StrictJsonParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DuplicateKey(msg) | Self::Syntax(msg) => f.write_str(msg),
            Self::MaxDepthExceeded { max_depth } => {
                write!(f, "JSON nesting depth exceeds maximum of {max_depth}")
            }
            Self::TrailingData(msg) => write!(f, "trailing data after JSON value: {msg}"),
        }
    }
}

#[cfg(any(
    feature = "full",
    feature = "wasm-verifier",
    feature = "kernel-verifier"
))]
impl std::error::Error for StrictJsonParseError {}

#[cfg(any(
    feature = "full",
    feature = "wasm-verifier",
    feature = "kernel-verifier"
))]
fn map_strict_json_error(err: arkhe_strict_json::StrictJsonError) -> StrictJsonParseError {
    match err {
        arkhe_strict_json::StrictJsonError::DuplicateKey { key } => {
            StrictJsonParseError::DuplicateKey(format!("duplicate JSON object key {key:?}"))
        }
        arkhe_strict_json::StrictJsonError::MaxDepthExceeded { max_depth } => {
            StrictJsonParseError::MaxDepthExceeded { max_depth }
        }
        arkhe_strict_json::StrictJsonError::TrailingData(msg) => {
            StrictJsonParseError::TrailingData(msg)
        }
        arkhe_strict_json::StrictJsonError::Syntax(msg)
        | arkhe_strict_json::StrictJsonError::Deserialization(msg) => {
            StrictJsonParseError::Syntax(msg)
        }
    }
}

/// Faz parsing estrito de bytes JSON em `serde_json::Value` usando
/// [`DEFAULT_MAX_JSON_DEPTH`], rejeitando chaves duplicadas (incluindo colisões
/// Unicode NFC), profundidade acima do limite e dados remanescentes
/// (AACA-F0.1 / V-01 / RFC 7515 §4), delegando ao crate SSOT `arkhe-strict-json`.
#[cfg(any(
    feature = "full",
    feature = "wasm-verifier",
    feature = "kernel-verifier"
))]
pub fn parse_json_value_no_duplicate_keys(
    bytes: &[u8],
) -> Result<serde_json::Value, StrictJsonParseError> {
    parse_json_value_no_duplicate_keys_with_depth(bytes, DEFAULT_MAX_JSON_DEPTH)
}

/// Faz parsing estrito de bytes JSON em `serde_json::Value` com limite explícito
/// de profundidade `max_depth`, rejeitando chaves duplicadas (incluindo colisões
/// Unicode NFC) e tokens remanescentes (AACA-F0.1 / V-01 / RFC 7515 §4),
/// delegando ao crate SSOT `arkhe-strict-json`.
#[cfg(any(
    feature = "full",
    feature = "wasm-verifier",
    feature = "kernel-verifier"
))]
pub fn parse_json_value_no_duplicate_keys_with_depth(
    bytes: &[u8],
    max_depth: usize,
) -> Result<serde_json::Value, StrictJsonParseError> {
    arkhe_strict_json::parse_json_value_no_duplicate_keys(bytes, max_depth)
        .map_err(map_strict_json_error)
}

/// Wrapper `&str` para [`parse_json_value_no_duplicate_keys`].
#[cfg(any(
    feature = "full",
    feature = "wasm-verifier",
    feature = "kernel-verifier"
))]
pub fn parse_json_str_no_duplicate_keys(
    s: &str,
) -> Result<serde_json::Value, StrictJsonParseError> {
    parse_json_value_no_duplicate_keys(s.as_bytes())
}

/// Faz parsing estrito de bytes JSON rejeitando chaves duplicadas em qualquer
/// profundidade (F0.1 / V-01 / RFC 7515 §4) e desserializa para `T`.
#[cfg(any(
    feature = "full",
    feature = "wasm-verifier",
    feature = "kernel-verifier"
))]
pub fn from_json_slice_strict<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
) -> Result<T, StrictJsonParseError> {
    arkhe_strict_json::from_slice_strict(bytes, DEFAULT_MAX_JSON_DEPTH)
        .map_err(map_strict_json_error)
}

/// Wrapper `&str` para [`from_json_slice_strict`].
#[cfg(any(
    feature = "full",
    feature = "wasm-verifier",
    feature = "kernel-verifier"
))]
pub fn from_json_str_strict<T: serde::de::DeserializeOwned>(
    s: &str,
) -> Result<T, StrictJsonParseError> {
    from_json_slice_strict(s.as_bytes())
}

/// Decodifica hexadecimal estrito em minúsculas (`[0-9a-f]`, comprimento par,
/// sem prefixo `0x`, sem espaços ou maiúsculas) para eliminar maleabilidade de
/// codificação em assinaturas, chaves, certificados e resumos verificados offline.
#[cfg(any(
    feature = "full",
    feature = "wasm-verifier",
    feature = "kernel-verifier",
    feature = "f02-verifier"
))]
pub fn decode_strict_lower_hex(input: &str) -> Result<Vec<u8>, &'static str> {
    if !input.len().is_multiple_of(2)
        || !input
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("invalid strict lowercase hex");
    }
    hex::decode(input).map_err(|_| "invalid strict lowercase hex")
}

#[cfg(all(
    test,
    any(
        feature = "full",
        feature = "wasm-verifier",
        feature = "kernel-verifier"
    )
))]
mod strict_json_tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, PartialEq, Eq, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SamplePayload {
        name: String,
        nested: SampleNested,
    }

    #[derive(Debug, PartialEq, Eq, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SampleNested {
        count: u64,
    }

    #[test]
    fn strict_json_deserializers_accept_valid_and_reject_duplicate_or_unknown_fields() {
        let valid = r#"{"name":"ok","nested":{"count":7}}"#;
        let parsed: SamplePayload = from_json_str_strict(valid).expect("JSON válido deve passar");
        assert_eq!(
            parsed,
            SamplePayload {
                name: "ok".to_string(),
                nested: SampleNested { count: 7 },
            }
        );
        let parsed_slice: SamplePayload =
            from_json_slice_strict(valid.as_bytes()).expect("slice JSON válido deve passar");
        assert_eq!(parsed_slice, parsed);

        let dup_root = r#"{"name":"ok","name":"evil","nested":{"count":7}}"#;
        let err = from_json_str_strict::<SamplePayload>(dup_root)
            .expect_err("chave duplicada na raiz deve falhar fechado");
        assert!(matches!(err, StrictJsonParseError::DuplicateKey(_)));
        assert!(err.to_string().contains("duplicate JSON object key"));

        let dup_nested = r#"{"name":"ok","nested":{"count":7,"count":8}}"#;
        let err = from_json_slice_strict::<SamplePayload>(dup_nested.as_bytes())
            .expect_err("chave duplicada aninhada deve falhar fechado");
        assert!(matches!(err, StrictJsonParseError::DuplicateKey(_)));
        assert!(err.to_string().contains("duplicate JSON object key"));

        let unknown = r#"{"name":"ok","nested":{"count":7},"extra":true}"#;
        let err = from_json_str_strict::<SamplePayload>(unknown)
            .expect_err("campo desconhecido deve falhar fechado");
        assert!(matches!(err, StrictJsonParseError::Syntax(_)));
        assert!(err.to_string().contains("unknown field"));
    }

    #[test]
    fn decode_strict_lower_hex_rejects_malleable_encodings() {
        assert_eq!(decode_strict_lower_hex(""), Ok(Vec::new()));
        assert_eq!(
            decode_strict_lower_hex("0123456789abcdef"),
            Ok(vec![0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef])
        );
        assert!(decode_strict_lower_hex("0123456789ABCDEF").is_err());
        assert!(decode_strict_lower_hex("0xdeadbeef").is_err());
        assert!(decode_strict_lower_hex(" deadbeef").is_err());
        assert!(decode_strict_lower_hex("deadbeef\n").is_err());
        assert!(decode_strict_lower_hex("abc").is_err());
        assert!(decode_strict_lower_hex("zzzz").is_err());
    }
}

#[cfg(all(
    test,
    any(
        feature = "full",
        feature = "wasm-verifier",
        feature = "kernel-verifier"
    )
))]
mod tests {
    use super::*;

    fn nested_objects(depth: usize) -> String {
        let mut s = String::new();
        for _ in 0..depth {
            s.push_str(r#"{"a":"#);
        }
        s.push('1');
        for _ in 0..depth {
            s.push('}');
        }
        s
    }

    fn nested_arrays(depth: usize) -> String {
        let mut s = String::new();
        for _ in 0..depth {
            s.push('[');
        }
        s.push('1');
        for _ in 0..depth {
            s.push(']');
        }
        s
    }

    #[test]
    fn strict_json_rejects_nfc_collision_and_depth_over_32() {
        // Colisão Unicode NFC: "é" (U+00E9) vs "e\u{0301}" (U+0065 U+0301).
        let nfc_collision = "{\"é\":1,\"e\u{0301}\":2}";
        let err = parse_json_str_no_duplicate_keys(nfc_collision)
            .expect_err("colisão Unicode NFC deve falhar fechado");
        assert!(
            matches!(err, StrictJsonParseError::DuplicateKey(_)),
            "esperava DuplicateKey para colisão NFC, obtido: {err:?}"
        );
        assert!(err.to_string().contains("duplicate JSON object key"));

        // Colisão NFC em objeto aninhado e escape Unicode.
        let nested_nfc = "{\"outer\":{\"caf\u{00e9}\":1,\"cafe\u{0301}\":2}}";
        let err = parse_json_value_no_duplicate_keys(nested_nfc.as_bytes())
            .expect_err("colisão NFC aninhada deve falhar fechado");
        assert!(matches!(err, StrictJsonParseError::DuplicateKey(_)));

        let escaped_dup = br#"{"a":1,"\u0061":2}"#;
        let err = parse_json_value_no_duplicate_keys(escaped_dup)
            .expect_err("colisão por escape Unicode deve falhar fechado");
        assert!(matches!(err, StrictJsonParseError::DuplicateKey(_)));

        // Limite exato de profundidade DEFAULT_MAX_JSON_DEPTH = 32.
        assert_eq!(DEFAULT_MAX_JSON_DEPTH, 32);
        let obj_32 = nested_objects(DEFAULT_MAX_JSON_DEPTH);
        assert!(
            parse_json_str_no_duplicate_keys(&obj_32).is_ok(),
            "profundidade exata 32 em objetos deve ser aceita"
        );
        let obj_33 = nested_objects(DEFAULT_MAX_JSON_DEPTH + 1);
        let err = parse_json_str_no_duplicate_keys(&obj_33)
            .expect_err("profundidade 33 em objetos deve falhar fechado");
        assert_eq!(
            err,
            StrictJsonParseError::MaxDepthExceeded {
                max_depth: DEFAULT_MAX_JSON_DEPTH
            }
        );

        let arr_32 = nested_arrays(DEFAULT_MAX_JSON_DEPTH);
        assert!(
            parse_json_str_no_duplicate_keys(&arr_32).is_ok(),
            "profundidade exata 32 em arrays deve ser aceita"
        );
        let arr_33 = nested_arrays(DEFAULT_MAX_JSON_DEPTH + 1);
        let err = parse_json_str_no_duplicate_keys(&arr_33)
            .expect_err("profundidade 33 em arrays deve falhar fechado");
        assert_eq!(
            err,
            StrictJsonParseError::MaxDepthExceeded {
                max_depth: DEFAULT_MAX_JSON_DEPTH
            }
        );

        // Limite explícito via parse_json_value_no_duplicate_keys_with_depth.
        let depth_two = br#"{"a":{"b":1}}"#;
        assert!(parse_json_value_no_duplicate_keys_with_depth(depth_two, 2).is_ok());
        let err = parse_json_value_no_duplicate_keys_with_depth(depth_two, 1)
            .expect_err("profundidade acima do limite explícito deve falhar fechado");
        assert_eq!(err, StrictJsonParseError::MaxDepthExceeded { max_depth: 1 });

        // Dados remanescentes (trailing data) após o valor JSON raiz.
        let trailing = br#"{"a":1}{"b":2}"#;
        let err = parse_json_value_no_duplicate_keys(trailing)
            .expect_err("tokens remanescentes devem falhar fechado");
        assert!(
            matches!(err, StrictJsonParseError::TrailingData(_)),
            "esperava TrailingData, obtido: {err:?}"
        );
        assert!(err.to_string().contains("trailing data"));
    }
}
