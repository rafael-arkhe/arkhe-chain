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

/// Profundidade máxima padrão de aninhamento JSON aceita pelo parse estrito AACA-F0.1.
pub const DEFAULT_MAX_JSON_DEPTH: usize = 32;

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

/// Faz parsing estrito de bytes JSON em `serde_json::Value` usando
/// [`DEFAULT_MAX_JSON_DEPTH`], rejeitando chaves duplicadas (incluindo colisões
/// Unicode NFC), profundidade acima do limite e dados remanescentes
/// (AACA-F0.1 / V-01 / RFC 7515 §4).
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
/// Unicode NFC) e tokens remanescentes (AACA-F0.1 / V-01 / RFC 7515 §4).
#[cfg(any(
    feature = "full",
    feature = "wasm-verifier",
    feature = "kernel-verifier"
))]
pub fn parse_json_value_no_duplicate_keys_with_depth(
    bytes: &[u8],
    max_depth: usize,
) -> Result<serde_json::Value, StrictJsonParseError> {
    use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
    use std::collections::HashSet;
    use std::fmt;
    use unicode_normalization::UnicodeNormalization;

    struct StrictValueSeed<'a> {
        depth: usize,
        max_depth: usize,
        failure: &'a mut Option<StrictJsonParseError>,
    }

    impl<'de> DeserializeSeed<'de> for StrictValueSeed<'_> {
        type Value = serde_json::Value;

        fn deserialize<D: Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> Result<Self::Value, D::Error> {
            deserializer.deserialize_any(self)
        }
    }

    impl<'de> Visitor<'de> for StrictValueSeed<'_> {
        type Value = serde_json::Value;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a valid JSON value without duplicate object keys (AACA-F0.1)")
        }

        fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
            Ok(serde_json::Value::Bool(v))
        }

        fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
            Ok(serde_json::Value::Number(v.into()))
        }

        fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
            Ok(serde_json::Value::Number(v.into()))
        }

        fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
            serde_json::Number::from_f64(v)
                .map(serde_json::Value::Number)
                .ok_or_else(|| E::custom("non-finite floating point number"))
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
            Ok(serde_json::Value::String(v.to_owned()))
        }

        fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
            Ok(serde_json::Value::String(v))
        }

        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(serde_json::Value::Null)
        }

        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(serde_json::Value::Null)
        }

        fn visit_some<D: Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> Result<Self::Value, D::Error> {
            deserializer.deserialize_any(self)
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let next_depth = self.depth.saturating_add(1);
            if next_depth > self.max_depth {
                *self.failure = Some(StrictJsonParseError::MaxDepthExceeded {
                    max_depth: self.max_depth,
                });
                return Err(de::Error::custom("JSON nesting depth exceeded"));
            }

            let mut items = Vec::new();
            while let Some(item) = seq.next_element_seed(StrictValueSeed {
                depth: next_depth,
                max_depth: self.max_depth,
                failure: self.failure,
            })? {
                items.push(item);
            }
            Ok(serde_json::Value::Array(items))
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let next_depth = self.depth.saturating_add(1);
            if next_depth > self.max_depth {
                *self.failure = Some(StrictJsonParseError::MaxDepthExceeded {
                    max_depth: self.max_depth,
                });
                return Err(de::Error::custom("JSON nesting depth exceeded"));
            }

            let mut seen = HashSet::new();
            let mut out = serde_json::Map::new();
            while let Some(key) = map.next_key::<String>()? {
                let norm_key: String = key.nfc().collect();
                if !seen.insert(norm_key.clone()) {
                    *self.failure = Some(StrictJsonParseError::DuplicateKey(format!(
                        "duplicate JSON object key {norm_key:?}"
                    )));
                    return Err(de::Error::custom("duplicate JSON object key"));
                }
                let value = map.next_value_seed(StrictValueSeed {
                    depth: next_depth,
                    max_depth: self.max_depth,
                    failure: self.failure,
                })?;
                out.insert(key, value);
            }
            Ok(serde_json::Value::Object(out))
        }
    }

    let mut failure: Option<StrictJsonParseError> = None;
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let seed = StrictValueSeed {
        depth: 0,
        max_depth,
        failure: &mut failure,
    };
    let parsed = seed.deserialize(&mut deserializer);

    if let Some(err) = failure {
        return Err(err);
    }

    let value = parsed.map_err(|e| StrictJsonParseError::Syntax(e.to_string()))?;
    deserializer
        .end()
        .map_err(|e| StrictJsonParseError::TrailingData(e.to_string()))?;

    Ok(value)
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
    let value = parse_json_value_no_duplicate_keys(bytes)?;
    serde_json::from_value(value).map_err(|e| StrictJsonParseError::Syntax(e.to_string()))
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
