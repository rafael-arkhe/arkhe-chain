//! Parse JSON estrito canônico conforme AACA-F0.1 (`UTF-8 -> NFC -> RFC 8785`).
//!
//! Fonte única de verdade (SSOT) compartilhada entre `arkhe-chain`, `arkhe`,
//! `arkhe-os` e `quadratic-agi`. Fornece primitivas de análise JSON *fail-closed*
//! que rejeitam:
//! - chaves duplicadas (inclusive por escape Unicode ou colisão de normalização NFC)
//!   em qualquer profundidade;
//! - profundidade de aninhamento acima do limite explícito (`max_depth`, padrão
//!   [`DEFAULT_MAX_JSON_DEPTH`] = `32`);
//! - tokens remanescentes após o valor JSON raiz ([`StrictJsonError::TrailingData`]);
//! - sintaxe JSON inválida ou UTF-8 malformado.

#![deny(unsafe_code)]
#![warn(missing_docs)]

use std::collections::HashSet;
use std::fmt;

use serde::de::{
    DeserializeOwned, DeserializeSeed, Error as DeError, MapAccess, SeqAccess, Visitor,
};
use serde::Deserialize;
use serde_json::{Map, Number, Value};
use thiserror::Error;
use unicode_normalization::UnicodeNormalization;

/// Profundidade máxima padrão de aninhamento JSON aceita pelo parse estrito F0.1.
pub const DEFAULT_MAX_JSON_DEPTH: usize = 32;

/// Suíte canônica de vetores dourados F0.1 embutida no crate SSOT.
pub const F01_GOLDEN_VECTORS_JSON: &str = include_str!("vectors/strict_json_f01_v1.json");

/// Erro retornado pelas primitivas de parse JSON estrito F0.1.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StrictJsonError {
    /// Chave duplicada ou colisão Unicode NFC detectada em um objeto JSON.
    #[error("chave JSON duplicada ou colisão NFC rejeitada sob F0.1: '{key}'")]
    DuplicateKey {
        /// Chave normalizada em NFC que colidiu.
        key: String,
    },
    /// Profundidade de aninhamento excedeu o limite configurado.
    #[error("profundidade de aninhamento JSON excede o limite de {max_depth}")]
    MaxDepthExceeded {
        /// Limite máximo de profundidade permitido.
        max_depth: usize,
    },
    /// Tokens remanescentes encontrados após o término do valor JSON raiz.
    #[error("tokens remanescentes proibidos após valor JSON sob F0.1: {0}")]
    TrailingData(String),
    /// Erro de sintaxe JSON ou codificação UTF-8 inválida.
    #[error("JSON inválido sob F0.1: {0}")]
    Syntax(String),
    /// Falha ao desserializar o valor JSON validado para o tipo de destino.
    #[error("falha na desserialização estrita F0.1: {0}")]
    Deserialization(String),
}

/// Resultado esperado de um vetor dourado F0.1.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum F01GoldenExpectation {
    /// O payload deve ser aceito pelo parser estrito.
    Ok,
    /// Deve falhar com [`StrictJsonError::DuplicateKey`].
    DuplicateKey,
    /// Deve falhar com [`StrictJsonError::MaxDepthExceeded`].
    MaxDepthExceeded,
    /// Deve falhar com [`StrictJsonError::TrailingData`].
    TrailingData,
    /// Deve falhar com [`StrictJsonError::Syntax`].
    Syntax,
}

/// Vetor dourado individual da suíte normativa F0.1.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct F01GoldenVector {
    /// Identificador único do vetor (ex.: `F01-ERR-NFC-001`).
    pub id: String,
    /// Descrição em `pt-BR` do caso de teste.
    pub description: String,
    /// Entrada JSON bruta a ser validada.
    pub input: String,
    /// Profundidade máxima aplicada ao vetor.
    pub max_depth: usize,
    /// Classe de resultado esperada.
    pub expected: F01GoldenExpectation,
    /// Chave NFC esperada quando `expected == DuplicateKey`.
    #[serde(default)]
    pub expected_key: Option<String>,
}

/// Conjunto completo de vetores dourados F0.1 carregado de [`F01_GOLDEN_VECTORS_JSON`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct F01GoldenVectorSuite {
    /// Versão do esquema dos vetores dourados.
    pub schema_version: String,
    /// Profundidade padrão declarada no contrato F0.1 (`32`).
    pub default_max_json_depth: usize,
    /// Lista ordenada de vetores de conformidade.
    pub vectors: Vec<F01GoldenVector>,
}

/// Carrega e valida a suíte canônica de vetores dourados F0.1 usando o próprio
/// parser estrito [`from_str_strict`].
pub fn load_f01_golden_vectors() -> Result<F01GoldenVectorSuite, StrictJsonError> {
    from_str_strict(F01_GOLDEN_VECTORS_JSON, DEFAULT_MAX_JSON_DEPTH)
}

/// Analisa `bytes` em um [`serde_json::Value`] rejeitando chaves duplicadas
/// (incluindo colisões Unicode NFC), profundidade acima de `max_depth` e
/// tokens remanescentes.
pub fn parse_json_value_no_duplicate_keys(
    bytes: &[u8],
    max_depth: usize,
) -> Result<Value, StrictJsonError> {
    let mut failure: Option<StrictJsonError> = None;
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

    let value = parsed.map_err(|e| StrictJsonError::Syntax(e.to_string()))?;
    deserializer
        .end()
        .map_err(|e| StrictJsonError::TrailingData(e.to_string()))?;

    Ok(value)
}

/// Wrapper `&str` para [`parse_json_value_no_duplicate_keys`].
pub fn parse_json_str_no_duplicate_keys(
    s: &str,
    max_depth: usize,
) -> Result<Value, StrictJsonError> {
    parse_json_value_no_duplicate_keys(s.as_bytes(), max_depth)
}

/// Desserializa `bytes` em `T` aplicando primeiro o parse JSON estrito F0.1
/// ([`parse_json_value_no_duplicate_keys`]) com limite de profundidade `max_depth`.
///
/// Combinada com `#[serde(deny_unknown_fields)]` em `T`, garante semântica JSON
/// fechada sem chaves duplicadas, sem campos desconhecidos, sem aninhamento
/// excessivo e sem tokens remanescentes.
pub fn from_slice_strict<T: DeserializeOwned>(
    bytes: &[u8],
    max_depth: usize,
) -> Result<T, StrictJsonError> {
    let _validated = parse_json_value_no_duplicate_keys(bytes, max_depth)?;
    serde_json::from_slice(bytes).map_err(|e| StrictJsonError::Deserialization(e.to_string()))
}

/// Wrapper `&str` para [`from_slice_strict`].
pub fn from_str_strict<T: DeserializeOwned>(
    s: &str,
    max_depth: usize,
) -> Result<T, StrictJsonError> {
    from_slice_strict(s.as_bytes(), max_depth)
}

struct StrictValueSeed<'a> {
    depth: usize,
    max_depth: usize,
    failure: &'a mut Option<StrictJsonError>,
}

impl<'de> DeserializeSeed<'de> for StrictValueSeed<'_> {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for StrictValueSeed<'_> {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("valor JSON válido sem chaves duplicadas (F0.1)")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: DeError,
    {
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| DeError::custom("número de ponto flutuante não finito em JSON"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(Value::String(value))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let next_depth = self.depth.saturating_add(1);
        if next_depth > self.max_depth {
            *self.failure = Some(StrictJsonError::MaxDepthExceeded {
                max_depth: self.max_depth,
            });
            return Err(DeError::custom("profundidade máxima JSON excedida"));
        }

        let mut items = Vec::new();
        while let Some(elem) = seq.next_element_seed(StrictValueSeed {
            depth: next_depth,
            max_depth: self.max_depth,
            failure: self.failure,
        })? {
            items.push(elem);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let next_depth = self.depth.saturating_add(1);
        if next_depth > self.max_depth {
            *self.failure = Some(StrictJsonError::MaxDepthExceeded {
                max_depth: self.max_depth,
            });
            return Err(DeError::custom("profundidade máxima JSON excedida"));
        }

        let mut seen = HashSet::new();
        let mut out = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            let norm_key: String = key.nfc().collect();
            if !seen.insert(norm_key.clone()) {
                *self.failure = Some(StrictJsonError::DuplicateKey { key: norm_key });
                return Err(DeError::custom("chave JSON duplicada ou colisão NFC"));
            }
            let value = map.next_value_seed(StrictValueSeed {
                depth: next_depth,
                max_depth: self.max_depth,
                failure: self.failure,
            })?;
            out.insert(key, value);
        }
        Ok(Value::Object(out))
    }
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;

    #[derive(Debug, Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    struct SamplePayload {
        name: String,
        count: u64,
    }

    #[test]
    fn accepts_valid_json_within_depth_limit() {
        let raw = br#"{"a":{"b":[1,true,null,"ok"]}}"#;
        let parsed = parse_json_value_no_duplicate_keys(raw, 3).expect("JSON válido");
        assert_eq!(parsed["a"]["b"][3], Value::String("ok".to_string()));
    }

    #[test]
    fn rejects_duplicate_keys_at_root_and_nested_objects() {
        let root_dup = br#"{"a":1,"a":2}"#;
        let err = parse_json_value_no_duplicate_keys(root_dup, DEFAULT_MAX_JSON_DEPTH)
            .expect_err("chave duplicada na raiz deve falhar");
        assert_eq!(
            err,
            StrictJsonError::DuplicateKey {
                key: "a".to_string()
            }
        );

        let nested_dup = br#"{"outer":[{"x":1,"x":2}]}"#;
        let err = parse_json_value_no_duplicate_keys(nested_dup, DEFAULT_MAX_JSON_DEPTH)
            .expect_err("chave duplicada aninhada deve falhar");
        assert_eq!(
            err,
            StrictJsonError::DuplicateKey {
                key: "x".to_string()
            }
        );
    }

    #[test]
    fn rejects_unicode_escape_and_nfc_colliding_keys() {
        let escaped = br#"{"a":1,"\u0061":2}"#;
        let err = parse_json_value_no_duplicate_keys(escaped, DEFAULT_MAX_JSON_DEPTH)
            .expect_err("escape Unicode duplicado deve falhar");
        assert!(matches!(err, StrictJsonError::DuplicateKey { key } if key == "a"));

        // "é" (U+00E9) vs "e\u0301" (U+0065 U+0301) colidem em NFC.
        let nfc_collision = "{\"caf\u{00e9}\":1,\"cafe\u{0301}\":2}".as_bytes();
        let err = parse_json_value_no_duplicate_keys(nfc_collision, DEFAULT_MAX_JSON_DEPTH)
            .expect_err("colisão NFC deve falhar");
        assert!(matches!(err, StrictJsonError::DuplicateKey { .. }));
    }

    #[test]
    fn enforces_max_depth_exact_boundary() {
        let depth_two = br#"{"a":{"b":1}}"#;
        assert!(parse_json_value_no_duplicate_keys(depth_two, 2).is_ok());
        let err = parse_json_value_no_duplicate_keys(depth_two, 1)
            .expect_err("profundidade acima do limite deve falhar");
        assert_eq!(err, StrictJsonError::MaxDepthExceeded { max_depth: 1 });

        let array_depth_three = br#"[[[1]]]"#;
        assert!(parse_json_value_no_duplicate_keys(array_depth_three, 3).is_ok());
        let err = parse_json_value_no_duplicate_keys(array_depth_three, 2)
            .expect_err("array aninhado acima do limite deve falhar");
        assert_eq!(err, StrictJsonError::MaxDepthExceeded { max_depth: 2 });
    }

    #[test]
    fn rejects_trailing_tokens() {
        let trailing = br#"{"a":1}{"b":2}"#;
        let err = parse_json_value_no_duplicate_keys(trailing, DEFAULT_MAX_JSON_DEPTH)
            .expect_err("tokens remanescentes devem falhar");
        assert!(matches!(err, StrictJsonError::TrailingData(_)));
    }

    #[test]
    fn from_slice_strict_combines_duplicate_key_and_deny_unknown_fields() {
        let ok = br#"{"name":"arkhe","count":7}"#;
        let parsed: SamplePayload =
            from_slice_strict(ok, DEFAULT_MAX_JSON_DEPTH).expect("payload válido");
        assert_eq!(
            parsed,
            SamplePayload {
                name: "arkhe".to_string(),
                count: 7,
            }
        );

        let dup = br#"{"name":"arkhe","name":"evil","count":7}"#;
        let err = from_slice_strict::<SamplePayload>(dup, DEFAULT_MAX_JSON_DEPTH)
            .expect_err("chave duplicada deve falhar");
        assert!(matches!(err, StrictJsonError::DuplicateKey { key } if key == "name"));

        let unknown = br#"{"name":"arkhe","count":7,"extra":true}"#;
        let err = from_slice_strict::<SamplePayload>(unknown, DEFAULT_MAX_JSON_DEPTH)
            .expect_err("campo desconhecido deve falhar");
        assert!(matches!(err, StrictJsonError::Deserialization(msg) if msg.contains("extra")));
    }
}
