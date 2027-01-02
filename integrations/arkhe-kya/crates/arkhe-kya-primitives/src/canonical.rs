//! Parser JSON estrito fail-closed (disciplina F0.1) compartilhado pelo stack `arkhe-kya`.
//!
//! Rejeita BOM UTF-8, entrada vazia, chaves duplicadas em qualquer profundidade
//! (incluindo chaves equivalentes após escape Unicode), números de ponto flutuante
//! não-finitos e dados residuais após o documento JSON.

use serde::de::{self, Deserialize, DeserializeOwned, Deserializer, MapAccess, SeqAccess, Visitor};
use std::fmt;

const DUPLICATE_KEY_SENTINEL: &str = "arkhe_kya_duplicate_json_key:";
const NON_FINITE_SENTINEL: &str = "arkhe_kya_non_finite_json_number";

struct StrictJsonValue(serde_json::Value);

impl<'de> Deserialize<'de> for StrictJsonValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StrictValueVisitor;

        impl<'de> Visitor<'de> for StrictValueVisitor {
            type Value = StrictJsonValue;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("um valor JSON válido sem chaves duplicadas")
            }

            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(serde_json::Value::Bool(v)))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(serde_json::Value::Number(v.into())))
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(serde_json::Value::Number(v.into())))
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                serde_json::Number::from_f64(v)
                    .map(|n| StrictJsonValue(serde_json::Value::Number(n)))
                    .ok_or_else(|| E::custom(NON_FINITE_SENTINEL))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(serde_json::Value::String(v.to_owned())))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(serde_json::Value::String(v)))
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(serde_json::Value::Null))
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(serde_json::Value::Null))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element::<StrictJsonValue>()? {
                    items.push(item.0);
                }
                Ok(StrictJsonValue(serde_json::Value::Array(items)))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut out = serde_json::Map::new();
                while let Some((key, value)) = map.next_entry::<String, StrictJsonValue>()? {
                    if out.contains_key(&key) {
                        return Err(de::Error::custom(format!("{DUPLICATE_KEY_SENTINEL}{key}")));
                    }
                    out.insert(key, value.0);
                }
                Ok(StrictJsonValue(serde_json::Value::Object(out)))
            }
        }

        deserializer.deserialize_any(StrictValueVisitor)
    }
}

/// Faz o parsing estrito F0.1 de uma string JSON para `serde_json::Value`,
/// rejeitando BOM UTF-8, entrada vazia, chaves duplicadas em qualquer profundidade,
/// números não-finitos e bytes residuais após o documento JSON.
pub fn parse_strict_json_value(raw: &str) -> Result<serde_json::Value, String> {
    if raw.starts_with('\u{FEFF}') {
        return Err("UTF8_BOM_FORBIDDEN".into());
    }
    if raw.trim().is_empty() {
        return Err("EMPTY_JSON_INPUT".into());
    }
    let mut deserializer = serde_json::Deserializer::from_str(raw);
    let parsed = StrictJsonValue::deserialize(&mut deserializer).map_err(|err| {
        let msg = err.to_string();
        if err.is_data() && msg.starts_with(DUPLICATE_KEY_SENTINEL) {
            return "DUPLICATE_JSON_KEY".to_string();
        }
        if err.is_data() && msg.starts_with(NON_FINITE_SENTINEL) {
            return "NON_FINITE_NUMBER".to_string();
        }
        "INVALID_JSON".to_string()
    })?;
    deserializer
        .end()
        .map_err(|_| "TRAILING_JSON_DATA".to_string())?;
    Ok(parsed.0)
}

/// Desserializa um tipo `T` a partir de JSON estrito F0.1, garantindo validação
/// pré-semântica fail-closed via [`parse_strict_json_value`] antes da desserialização tipada.
pub fn parse_strict_json<T: DeserializeOwned>(raw: &str) -> Result<T, String> {
    let value = parse_strict_json_value(raw)?;
    serde_json::from_value(value).map_err(|_| "INVALID_JSON".into())
}

/// Desserializa um tipo `T` a partir de bytes UTF-8 contendo JSON estrito F0.1.
pub fn parse_strict_json_slice<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    let raw = std::str::from_utf8(bytes).map_err(|_| "INVALID_UTF8".to_string())?;
    parse_strict_json(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, PartialEq, Eq, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Sample {
        a: u32,
        nested: Nested,
    }

    #[derive(Debug, PartialEq, Eq, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Nested {
        flag: bool,
    }

    #[test]
    fn parses_valid_strict_json_and_slice() {
        let raw = r#"{"a":42,"nested":{"flag":true}}"#;
        let parsed: Sample = parse_strict_json(raw).expect("valid strict json");
        assert_eq!(
            parsed,
            Sample {
                a: 42,
                nested: Nested { flag: true }
            }
        );
        let from_slice: Sample = parse_strict_json_slice(raw.as_bytes()).expect("valid slice");
        assert_eq!(from_slice, parsed);
    }

    #[test]
    fn rejects_duplicate_keys_at_root_nested_array_and_unicode_escape() {
        assert_eq!(
            parse_strict_json_value(r#"{"a":1,"a":2}"#).unwrap_err(),
            "DUPLICATE_JSON_KEY"
        );
        assert_eq!(
            parse_strict_json_value(r#"{"outer":{"k":1,"k":2}}"#).unwrap_err(),
            "DUPLICATE_JSON_KEY"
        );
        assert_eq!(
            parse_strict_json_value(r#"[{"x":1,"x":2}]"#).unwrap_err(),
            "DUPLICATE_JSON_KEY"
        );
        assert_eq!(
            parse_strict_json_value(r#"{"a":1,"\u0061":2}"#).unwrap_err(),
            "DUPLICATE_JSON_KEY"
        );
    }

    #[test]
    fn rejects_utf8_bom_empty_trailing_data_and_invalid_utf8() {
        assert_eq!(
            parse_strict_json_value("\u{FEFF}{\"a\":1}").unwrap_err(),
            "UTF8_BOM_FORBIDDEN"
        );
        assert_eq!(
            parse_strict_json_value("   \n\t ").unwrap_err(),
            "EMPTY_JSON_INPUT"
        );
        assert_eq!(
            parse_strict_json_value(r#"{"a":1} {"b":2}"#).unwrap_err(),
            "TRAILING_JSON_DATA"
        );
        assert_eq!(
            parse_strict_json_slice::<serde_json::Value>(&[0xff, 0xfe]).unwrap_err(),
            "INVALID_UTF8"
        );
    }

    #[test]
    fn rejects_unknown_fields_on_strict_structs() {
        let raw = r#"{"a":42,"nested":{"flag":true},"extra":1}"#;
        assert_eq!(
            parse_strict_json::<Sample>(raw).unwrap_err(),
            "INVALID_JSON"
        );
    }
}
