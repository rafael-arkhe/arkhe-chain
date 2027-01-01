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

/// Erro retornado pelo parser JSON estrito sem chaves duplicadas.
#[cfg(any(
    feature = "full",
    feature = "wasm-verifier",
    feature = "kernel-verifier"
))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StrictJsonParseError {
    DuplicateKey(String),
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
        other => StrictJsonParseError::Syntax(other.to_string()),
    }
}

/// Faz parsing estrito de bytes JSON em `serde_json::Value`, rejeitando
/// qualquer objeto com chaves duplicadas (incluindo colisões Unicode NFC),
/// profundidade acima de [`DEFAULT_MAX_JSON_DEPTH`] (`32`) e dados remanescentes
/// (F0.1 / V-01 / RFC 7515 §4), delegando ao crate SSOT `arkhe-strict-json`.
#[cfg(any(
    feature = "full",
    feature = "wasm-verifier",
    feature = "kernel-verifier"
))]
pub fn parse_json_value_no_duplicate_keys(
    bytes: &[u8],
) -> Result<serde_json::Value, StrictJsonParseError> {
    arkhe_strict_json::parse_json_value_no_duplicate_keys(bytes, DEFAULT_MAX_JSON_DEPTH)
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
