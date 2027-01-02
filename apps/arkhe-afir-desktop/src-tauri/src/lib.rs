#![deny(unsafe_code)]
//! Núcleo determinístico e offline do comando `verify_afir_bundle` para `arkhe-afir-desktop`.
//!
//! Opera em modo fail-closed, rejeitando JSON com chaves duplicadas, campos desconhecidos,
//! digests malformados ou divergência de resumo `BLAKE3`. Nunca concede autoridade de execução.

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const AFIR_DESKTOP_BUNDLE_SCHEMA: &str = "arkhe-afir-bundle/v1";
pub const MAX_BUNDLE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AfirDesktopVerifyError {
    #[error("pacote AFiR vazio ou acima do limite permitido")]
    InvalidSize,
    #[error("JSON estrito inválido: {0}")]
    InvalidStrictJson(String),
    #[error("schema incompatível: esperado {AFIR_DESKTOP_BUNDLE_SCHEMA}, recebido {0}")]
    UnsupportedSchema(String),
    #[error("digest BLAKE3 hexadecimal inválido")]
    InvalidDigestFormat,
    #[error("divergência fail-closed do resumo BLAKE3 do payload")]
    PayloadDigestMismatch,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AfirBundleInput {
    pub schema: String,
    pub bundle_id: String,
    pub payload_utf8: String,
    pub payload_blake3: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AfirBundleVerdict {
    pub verified: bool,
    pub authority: bool,
    pub bundle_id: String,
    pub computed_blake3: String,
    pub reason: String,
}

pub fn verify_afir_bundle(raw_json: &str) -> Result<AfirBundleVerdict, AfirDesktopVerifyError> {
    if raw_json.trim().is_empty() || raw_json.len() > MAX_BUNDLE_BYTES {
        return Err(AfirDesktopVerifyError::InvalidSize);
    }
    let bundle: AfirBundleInput =
        arkhe_strict_json::from_str_strict(raw_json, arkhe_strict_json::DEFAULT_MAX_JSON_DEPTH)
            .map_err(|e| AfirDesktopVerifyError::InvalidStrictJson(e.to_string()))?;

    if bundle.schema != AFIR_DESKTOP_BUNDLE_SCHEMA {
        return Err(AfirDesktopVerifyError::UnsupportedSchema(bundle.schema));
    }
    if bundle.bundle_id.trim().is_empty() {
        return Err(AfirDesktopVerifyError::InvalidStrictJson(
            "bundle_id vazio".to_string(),
        ));
    }
    if bundle.payload_blake3.len() != 64
        || !bundle
            .payload_blake3
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(AfirDesktopVerifyError::InvalidDigestFormat);
    }

    let computed = blake3::hash(bundle.payload_utf8.as_bytes())
        .to_hex()
        .to_string();
    if computed != bundle.payload_blake3 {
        return Err(AfirDesktopVerifyError::PayloadDigestMismatch);
    }

    Ok(AfirBundleVerdict {
        verified: true,
        authority: false,
        bundle_id: bundle.bundle_id,
        computed_blake3: computed,
        reason: "AFIR_BUNDLE_DIGEST_VERIFIED".to_string(),
    })
}
