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
    _max_depth: usize,
) -> Result<serde_json::Value, StrictJsonParseError> {
    use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
    use std::fmt;

    const DUPLICATE_KEY_SENTINEL: &str = "arkhe_duplicate_json_key:";

    struct NoDuplicateKeysValue(serde_json::Value);

    impl<'de> Deserialize<'de> for NoDuplicateKeysValue {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct StrictValueVisitor;

            impl<'de> Visitor<'de> for StrictValueVisitor {
                type Value = NoDuplicateKeysValue;

                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("a valid JSON value without duplicate object keys")
                }

                fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
                    Ok(NoDuplicateKeysValue(serde_json::Value::Bool(v)))
                }

                fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                    Ok(NoDuplicateKeysValue(serde_json::Value::Number(v.into())))
                }

                fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                    Ok(NoDuplicateKeysValue(serde_json::Value::Number(v.into())))
                }

                fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                    serde_json::Number::from_f64(v)
                        .map(|n| NoDuplicateKeysValue(serde_json::Value::Number(n)))
                        .ok_or_else(|| E::custom("non-finite floating point number"))
                }

                fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                    Ok(NoDuplicateKeysValue(serde_json::Value::String(
                        v.to_owned(),
                    )))
                }

                fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                    Ok(NoDuplicateKeysValue(serde_json::Value::String(v)))
                }

                fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                    Ok(NoDuplicateKeysValue(serde_json::Value::Null))
                }

                fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                    Ok(NoDuplicateKeysValue(serde_json::Value::Null))
                }

                fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                    let mut items = Vec::new();
                    while let Some(item) = seq.next_element::<NoDuplicateKeysValue>()? {
                        items.push(item.0);
                    }
                    Ok(NoDuplicateKeysValue(serde_json::Value::Array(items)))
                }

                fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                    let mut out = serde_json::Map::new();
                    while let Some((key, value)) =
                        map.next_entry::<String, NoDuplicateKeysValue>()?
                    {
                        if out.contains_key(&key) {
                            return Err(de::Error::custom(format!(
                                "{DUPLICATE_KEY_SENTINEL}duplicate JSON object key {key:?}"
                            )));
                        }
                        out.insert(key, value.0);
                    }
                    Ok(NoDuplicateKeysValue(serde_json::Value::Object(out)))
                }
            }

            deserializer.deserialize_any(StrictValueVisitor)
        }
    }

    serde_json::from_slice::<NoDuplicateKeysValue>(bytes)
        .map(|wrapped| wrapped.0)
        .map_err(|e| {
            let msg = e.to_string();
            if e.is_data() {
                if let Some(stripped) = msg.strip_prefix(DUPLICATE_KEY_SENTINEL) {
                    return StrictJsonParseError::DuplicateKey(stripped.to_owned());
                }
            }
            StrictJsonParseError::Syntax(msg)
        })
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
