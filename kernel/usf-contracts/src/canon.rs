//! Perfil de canonicalização determinística `USF-CANON-1` (`ADR-XCF-010`).
//!
//! `USF-CANON-1 = JCS (RFC 8785) + USF INPUT VALIDATION PROFILE`.
//!
//! Ordem normativa de processamento:
//! 1. Rejeição de entrada vazia e BOM UTF-8;
//! 2. Parsing JSON com detecção de chaves duplicadas em qualquer profundidade;
//! 3. Validação Unicode NFC estrita (rejeita entradas fora de NFC sem normalizar silenciosamente);
//! 4. Validação numérica estrita (inteiros no intervalo seguro `±(2^53 - 1)`, sem ponto flutuante);
//! 5. Desserialização estrita para o contrato tipado com `#[serde(deny_unknown_fields)]`;
//! 6. Serialização canônica JCS (RFC 8785) em UTF-8 sem espaços extras;
//! 7. Cálculo de digest SHA-256 hexadecimal minúsculo (64 caracteres).

use crate::error::UsfContractError;
use serde::{
    de::{self, DeserializeOwned, DeserializeSeed, MapAccess, SeqAccess, Visitor},
    Serialize,
};
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fmt;
use unicode_normalization::is_nfc;

/// Menor inteiro seguro interoperável em JSON (`-(2^53 - 1)`).
pub const JSON_SAFE_INT_MIN: i64 = -9_007_199_254_740_991;

/// Maior inteiro seguro interoperável em JSON (`2^53 - 1`).
pub const JSON_SAFE_INT_MAX: i64 = 9_007_199_254_740_991;

/// Maior inteiro sem sinal seguro interoperável em JSON (`2^53 - 1`).
pub const JSON_SAFE_UINT_MAX: u64 = 9_007_199_254_740_991;

/// Valida que `value` já está em forma normal Unicode NFC (sem normalização silenciosa).
pub fn validate_nfc(value: &str, path: &str) -> Result<(), UsfContractError> {
    if !is_nfc(value) {
        return Err(UsfContractError::NonNfcString {
            path: path.to_string(),
        });
    }
    Ok(())
}

/// Valida que `digest` possui exatamente 64 dígitos hexadecimais minúsculos (SHA-256).
pub fn validate_sha256_hex(digest: &str, field: &str) -> Result<(), UsfContractError> {
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(UsfContractError::InvalidDigest {
            field: field.to_string(),
            value: digest.to_string(),
        });
    }
    Ok(())
}

/// Valida recursivamente um [`serde_json::Value`] sob as regras de entrada `USF-CANON-1`.
pub fn validate_canon_value(value: &Value, path: &str) -> Result<(), UsfContractError> {
    match value {
        Value::Null | Value::Bool(_) => Ok(()),
        Value::String(s) => validate_nfc(s, path),
        Value::Number(n) => validate_canon_number(n, path),
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                let child_path = format!("{path}[{idx}]");
                validate_canon_value(item, &child_path)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for (k, v) in map {
                let key_path = if path == "$" {
                    format!("$.{k}")
                } else {
                    format!("{path}.{k}")
                };
                validate_nfc(k, &key_path)?;
                validate_canon_value(v, &key_path)?;
            }
            Ok(())
        }
    }
}

fn validate_canon_number(n: &Number, path: &str) -> Result<(), UsfContractError> {
    if let Some(v) = n.as_i64() {
        if !(JSON_SAFE_INT_MIN..=JSON_SAFE_INT_MAX).contains(&v) {
            return Err(UsfContractError::UnsafeInteger {
                path: path.to_string(),
                value: v.to_string(),
            });
        }
        return Ok(());
    }
    if let Some(v) = n.as_u64() {
        if v > JSON_SAFE_UINT_MAX {
            return Err(UsfContractError::UnsafeInteger {
                path: path.to_string(),
                value: v.to_string(),
            });
        }
        return Ok(());
    }
    Err(UsfContractError::ForbiddenFloat {
        path: path.to_string(),
    })
}

/// Faz o parsing estrito de um JSON sob `USF-CANON-1`, rejeitando:
/// - entrada vazia ou BOM UTF-8;
/// - chaves duplicadas em qualquer nível de aninhamento;
/// - strings fora de Unicode NFC;
/// - números de ponto flutuante;
/// - inteiros fora do intervalo seguro JSON `±(2^53 - 1)`;
/// - caracteres extras após o documento JSON.
pub fn parse_strict_json_value(raw: &str) -> Result<Value, UsfContractError> {
    if raw.starts_with('\u{FEFF}') {
        return Err(UsfContractError::Utf8BomForbidden);
    }
    if raw.trim().is_empty() {
        return Err(UsfContractError::EmptyInput);
    }

    let mut de = serde_json::Deserializer::from_str(raw);
    let mut state = StrictParseState::default();
    let seed = StrictValueSeed {
        path: "$".to_string(),
        state: &mut state,
    };

    let parsed = seed.deserialize(&mut de);
    if let Some(err) = state.first_error {
        return Err(err);
    }
    let value = parsed.map_err(|err| UsfContractError::JsonSyntax(err.to_string()))?;
    de.end()
        .map_err(|err| UsfContractError::JsonSyntax(err.to_string()))?;
    Ok(value)
}

/// Desserializa um contrato F1 a partir de JSON estrito sob `USF-CANON-1`.
///
/// Combina a validação pré-semântica de [`parse_strict_json_value`] (chaves duplicadas,
/// NFC, inteiros seguros, ausência de floats) com a desserialização fortemente tipada do
/// contrato (que aplica `#[serde(deny_unknown_fields)]`).
pub fn from_strict_json<T: DeserializeOwned>(raw: &str) -> Result<T, UsfContractError> {
    let value = parse_strict_json_value(raw)?;
    serde_json::from_value(value).map_err(|err| UsfContractError::JsonSyntax(err.to_string()))
}

/// Serializa um contrato em bytes UTF-8 canônicos sob `USF-CANON-1` (JCS, RFC 8785).
pub fn canonical_jcs_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, UsfContractError> {
    let json_val = serde_json::to_value(value)
        .map_err(|err| UsfContractError::Canonicalization(err.to_string()))?;
    validate_canon_value(&json_val, "$")?;
    serde_jcs::to_vec(&json_val).map_err(|err| UsfContractError::Canonicalization(err.to_string()))
}

/// Serializa um contrato em string UTF-8 canônica sob `USF-CANON-1` (JCS, RFC 8785).
pub fn canonical_jcs_string<T: Serialize>(value: &T) -> Result<String, UsfContractError> {
    let bytes = canonical_jcs_bytes(value)?;
    String::from_utf8(bytes).map_err(|err| UsfContractError::Canonicalization(err.to_string()))
}

/// Calcula o digest SHA-256 (64 hex minúsculos) sobre os bytes canônicos `USF-CANON-1`.
pub fn sha256_jcs_hex<T: Serialize>(value: &T) -> Result<String, UsfContractError> {
    let bytes = canonical_jcs_bytes(value)?;
    Ok(sha256_bytes_hex(&bytes))
}

/// Calcula o digest SHA-256 (64 hex minúsculos) sobre uma fatia de bytes brutos.
#[must_use]
pub fn sha256_bytes_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

#[derive(Default)]
struct StrictParseState {
    first_error: Option<UsfContractError>,
}

impl StrictParseState {
    fn record(&mut self, err: UsfContractError) {
        if self.first_error.is_none() {
            self.first_error = Some(err);
        }
    }
}

struct StrictValueSeed<'a> {
    path: String,
    state: &'a mut StrictParseState,
}

impl<'de> DeserializeSeed<'de> for StrictValueSeed<'_> {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictValueVisitor {
            path: self.path,
            state: self.state,
        })
    }
}

struct StrictValueVisitor<'a> {
    path: String,
    state: &'a mut StrictParseState,
}

impl<'de> Visitor<'de> for StrictValueVisitor<'_> {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("um valor JSON válido sob o perfil USF-CANON-1")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if !(JSON_SAFE_INT_MIN..=JSON_SAFE_INT_MAX).contains(&v) {
            self.state.record(UsfContractError::UnsafeInteger {
                path: self.path,
                value: v.to_string(),
            });
            return Err(de::Error::custom("inteiro fora do intervalo seguro JSON"));
        }
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if v > JSON_SAFE_UINT_MAX {
            self.state.record(UsfContractError::UnsafeInteger {
                path: self.path,
                value: v.to_string(),
            });
            return Err(de::Error::custom("inteiro fora do intervalo seguro JSON"));
        }
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_f64<E>(self, _v: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.state
            .record(UsfContractError::ForbiddenFloat { path: self.path });
        Err(de::Error::custom(
            "ponto flutuante proibido sob USF-CANON-1",
        ))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if !is_nfc(v) {
            self.state
                .record(UsfContractError::NonNfcString { path: self.path });
            return Err(de::Error::custom("string fora de Unicode NFC"));
        }
        Ok(Value::String(v.to_string()))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if !is_nfc(&v) {
            self.state
                .record(UsfContractError::NonNfcString { path: self.path });
            return Err(de::Error::custom("string fora de Unicode NFC"));
        }
        Ok(Value::String(v))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut items = Vec::new();
        let mut idx = 0usize;
        while let Some(elem) = seq.next_element_seed(StrictValueSeed {
            path: format!("{}[{idx}]", self.path),
            state: self.state,
        })? {
            items.push(elem);
            idx += 1;
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut seen = HashSet::new();
        let mut out = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            let child_path = if self.path == "$" {
                format!("$.{key}")
            } else {
                format!("{}.{key}", self.path)
            };
            if !is_nfc(&key) {
                self.state
                    .record(UsfContractError::NonNfcString { path: child_path });
                return Err(de::Error::custom("chave JSON fora de Unicode NFC"));
            }
            if !seen.insert(key.clone()) {
                self.state.record(UsfContractError::DuplicateJsonKey {
                    path: self.path,
                    key,
                });
                return Err(de::Error::custom("chave JSON duplicada detectada"));
            }
            let val = map.next_value_seed(StrictValueSeed {
                path: child_path,
                state: self.state,
            })?;
            out.insert(key, val);
        }
        Ok(Value::Object(out))
    }
}
