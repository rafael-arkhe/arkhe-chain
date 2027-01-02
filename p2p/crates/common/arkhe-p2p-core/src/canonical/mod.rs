use std::collections::{BTreeMap, HashMap};
use std::fmt;
use unicode_normalization::UnicodeNormalization;

mod serializer;
pub use serializer::{to_cbor_value, to_vec};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CborValue {
    Unsigned(u64),
    Negative(i64), // -1 to -2^64
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CborValue>),
    Map(BTreeMap<CborValue, CborValue>),
    Bool(bool),
    Null,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    ResourceLimitExceeded,
    UnexpectedEof,
    InvalidEncoding,
    ForbiddenType,
    DuplicateKey,
    DuplicateJsonKey(String),
    NfcKeyCollision(String),
    InvalidJson(String),
    NotShortestEncoding,
    NonCanonicalMapOrder,
    TrailingBytes,
    Serialization(String),
}

/// Alias canônico de erro para serialização e desserialização estrita (CBOR e JSON).
pub type CanonicalError = Error;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ResourceLimitExceeded => write!(f, "CBOR decoder resource limit exceeded"),
            Self::UnexpectedEof => write!(f, "unexpected end of CBOR input"),
            Self::InvalidEncoding => write!(f, "invalid canonical CBOR encoding"),
            Self::ForbiddenType => write!(f, "forbidden CBOR type in AKG-CBOR-v1"),
            Self::DuplicateKey => write!(f, "duplicate map key in CBOR map"),
            Self::DuplicateJsonKey(key) => {
                write!(f, "chave JSON duplicada rejeitada em modo estrito: {key}")
            }
            Self::NfcKeyCollision(key) => {
                write!(f, "colisão Unicode NFC rejeitada em modo estrito: {key}")
            }
            Self::InvalidJson(msg) => write!(f, "payload JSON inválido: {msg}"),
            Self::NotShortestEncoding => write!(f, "non-shortest CBOR integer/length encoding"),
            Self::NonCanonicalMapOrder => {
                write!(f, "CBOR map keys violate RFC 8949 §4.2.1 bytewise order")
            }
            Self::TrailingBytes => write!(f, "trailing bytes after canonical CBOR item"),
            Self::Serialization(msg) => write!(f, "CBOR serialization error: {msg}"),
        }
    }
}

impl std::error::Error for Error {}

impl serde::ser::Error for Error {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self::Serialization(msg.to_string())
    }
}

pub struct DecoderConfig {
    pub max_total_input_bytes: u64,
    pub max_bytes_per_string: u64,
    pub max_collection_members: u64,
    pub max_nesting_depth: u32,
    pub max_item_budget: u64,
}

impl Default for DecoderConfig {
    fn default() -> Self {
        Self {
            max_total_input_bytes: 1024 * 1024,
            max_bytes_per_string: 512 * 1024,
            max_collection_members: 4096,
            max_nesting_depth: 64,
            max_item_budget: 1_000_000,
        }
    }
}

pub fn encode(value: &CborValue) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    encode_value(value, &mut out)?;
    Ok(out)
}

fn encode_value(value: &CborValue, out: &mut Vec<u8>) -> Result<(), Error> {
    match value {
        CborValue::Unsigned(v) => encode_type_and_val(0, *v, out),
        CborValue::Negative(v) => {
            if *v >= 0 {
                return Err(Error::InvalidEncoding);
            }
            let encoded = (-1i128 - (*v as i128)) as u64;
            encode_type_and_val(1, encoded, out);
        }
        CborValue::Bytes(v) => {
            encode_type_and_val(2, v.len() as u64, out);
            out.extend_from_slice(v);
        }
        CborValue::Text(v) => {
            encode_type_and_val(3, v.len() as u64, out);
            out.extend_from_slice(v.as_bytes());
        }
        CborValue::Array(arr) => {
            encode_type_and_val(4, arr.len() as u64, out);
            for item in arr {
                encode_value(item, out)?;
            }
        }
        CborValue::Map(map) => {
            encode_type_and_val(5, map.len() as u64, out);

            let mut entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(map.len());
            for (k, v) in map {
                let mut ek = Vec::new();
                let mut ev = Vec::new();
                encode_value(k, &mut ek)?;
                encode_value(v, &mut ev)?;
                entries.push((ek, ev));
            }

            // RFC 8949 §4.2.1: bytewise lexicographical order of encoded keys.
            entries.sort_by(|a, b| a.0.cmp(&b.0));

            for pair in entries.windows(2) {
                if pair[0].0 == pair[1].0 {
                    return Err(Error::DuplicateKey);
                }
            }

            for (ek, ev) in entries {
                out.extend_from_slice(&ek);
                out.extend_from_slice(&ev);
            }
        }
        CborValue::Bool(false) => {
            out.push(0b111_00000 | 20);
        }
        CborValue::Bool(true) => {
            out.push(0b111_00000 | 21);
        }
        CborValue::Null => {
            out.push(0b111_00000 | 22);
        }
    }
    Ok(())
}

fn encode_type_and_val(major: u8, val: u64, out: &mut Vec<u8>) {
    let mt = major << 5;
    if val < 24 {
        out.push(mt | (val as u8));
    } else if val <= u8::MAX as u64 {
        out.push(mt | 24);
        out.push(val as u8);
    } else if val <= u16::MAX as u64 {
        out.push(mt | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u32::MAX as u64 {
        out.push(mt | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(mt | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

pub struct Decoder<'a> {
    data: &'a [u8],
    pos: usize,
    remaining_item_budget: u64,
    remaining_byte_budget: u64,
    current_depth: u32,
    config: DecoderConfig,
}

impl<'a> Decoder<'a> {
    pub fn new(data: &'a [u8], config: DecoderConfig) -> Result<Self, Error> {
        if data.len() as u64 > config.max_total_input_bytes {
            return Err(Error::ResourceLimitExceeded);
        }
        let byte_budget = data.len() as u64;
        Ok(Self {
            data,
            pos: 0,
            remaining_item_budget: config.max_item_budget,
            remaining_byte_budget: byte_budget,
            current_depth: 0,
            config,
        })
    }

    pub fn decode(&mut self) -> Result<CborValue, Error> {
        let val = self.decode_value()?;
        if self.pos != self.data.len() {
            return Err(Error::TrailingBytes);
        }
        Ok(val)
    }

    fn decode_value(&mut self) -> Result<CborValue, Error> {
        if self.pos >= self.data.len() {
            return Err(Error::UnexpectedEof);
        }

        self.remaining_byte_budget = self
            .remaining_byte_budget
            .checked_sub(1)
            .ok_or(Error::ResourceLimitExceeded)?;

        let initial = self.data[self.pos];
        self.pos += 1;

        let major = initial >> 5;
        let additional = initial & 0x1f;

        match major {
            0 => {
                let val = self.read_val(additional)?;
                Ok(CborValue::Unsigned(val))
            }
            1 => {
                let val = self.read_val(additional)?;
                if val > (i64::MAX as u64) {
                    return Err(Error::InvalidEncoding);
                }
                Ok(CborValue::Negative(-1 - (val as i64)))
            }
            2 => {
                let len = self.read_val(additional)?;
                self.check_string_length(len)?;
                self.check_byte_budget(len)?;
                let bytes = self.read_bytes(len as usize)?;
                Ok(CborValue::Bytes(bytes.to_vec()))
            }
            3 => {
                let len = self.read_val(additional)?;
                self.check_string_length(len)?;
                self.check_byte_budget(len)?;
                let bytes = self.read_bytes(len as usize)?;
                let s = String::from_utf8(bytes.to_vec()).map_err(|_| Error::InvalidEncoding)?;
                Ok(CborValue::Text(s))
            }
            4 => {
                let len = self.read_val(additional)?;
                self.check_collection_length(len)?;
                self.consume_item_budget(len)?;

                self.current_depth += 1;
                if self.current_depth > self.config.max_nesting_depth {
                    return Err(Error::ResourceLimitExceeded);
                }

                let mut arr = Vec::with_capacity(len as usize);
                for _ in 0..len {
                    arr.push(self.decode_value()?);
                }

                self.current_depth -= 1;
                Ok(CborValue::Array(arr))
            }
            5 => {
                let len = self.read_val(additional)?;
                self.check_collection_length(len)?;
                self.consume_item_budget(len.checked_mul(2).ok_or(Error::ResourceLimitExceeded)?)?;

                self.current_depth += 1;
                if self.current_depth > self.config.max_nesting_depth {
                    return Err(Error::ResourceLimitExceeded);
                }

                let mut map = BTreeMap::new();
                let mut last_key_encoded: Option<Vec<u8>> = None;

                for _ in 0..len {
                    let key_start = self.pos;
                    let k = self.decode_value()?;
                    let key_end = self.pos;
                    let key_bytes = self.data[key_start..key_end].to_vec();

                    if let Some(ref last) = last_key_encoded {
                        // RFC 8949 §4.2.1: keys MUST be strictly increasing in bytewise lexicographical order.
                        match last.cmp(&key_bytes) {
                            std::cmp::Ordering::Greater => return Err(Error::NonCanonicalMapOrder),
                            std::cmp::Ordering::Equal => return Err(Error::DuplicateKey),
                            std::cmp::Ordering::Less => {}
                        }
                    }

                    last_key_encoded = Some(key_bytes.clone()); // store canonical bytes directly for comparison next iteration

                    let v = self.decode_value()?;
                    map.insert(k, v);
                }

                self.current_depth -= 1;
                Ok(CborValue::Map(map))
            }
            6 => Err(Error::ForbiddenType),
            7 => match additional {
                20 => Ok(CborValue::Bool(false)),
                21 => Ok(CborValue::Bool(true)),
                22 => Ok(CborValue::Null),
                25..=27 => Err(Error::ForbiddenType),
                31 => Err(Error::InvalidEncoding),
                _ => Err(Error::ForbiddenType),
            },
            _ => Err(Error::InvalidEncoding),
        }
    }

    fn read_val(&mut self, additional: u8) -> Result<u64, Error> {
        match additional {
            0..=23 => Ok(additional as u64),
            24 => {
                let b = self.read_bytes(1)?;
                let v = b[0] as u64;
                if v < 24 {
                    return Err(Error::NotShortestEncoding);
                }
                Ok(v)
            }
            25 => {
                let b = self.read_bytes(2)?;
                let v = u16::from_be_bytes([b[0], b[1]]) as u64;
                if v <= u8::MAX as u64 {
                    return Err(Error::NotShortestEncoding);
                }
                Ok(v)
            }
            26 => {
                let b = self.read_bytes(4)?;
                let v = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as u64;
                if v <= u16::MAX as u64 {
                    return Err(Error::NotShortestEncoding);
                }
                Ok(v)
            }
            27 => {
                let b = self.read_bytes(8)?;
                let mut arr = [0; 8];
                arr.copy_from_slice(b);
                let v = u64::from_be_bytes(arr);
                if v <= u32::MAX as u64 {
                    return Err(Error::NotShortestEncoding);
                }
                Ok(v)
            }
            31 => Err(Error::InvalidEncoding),
            _ => Err(Error::InvalidEncoding),
        }
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let end = self.pos.checked_add(len).ok_or(Error::UnexpectedEof)?;
        if end > self.data.len() {
            return Err(Error::UnexpectedEof);
        }
        let b = &self.data[self.pos..end];
        self.pos = end;
        self.remaining_byte_budget = self
            .remaining_byte_budget
            .checked_sub(len as u64)
            .ok_or(Error::ResourceLimitExceeded)?;
        Ok(b)
    }

    fn check_string_length(&self, len: u64) -> Result<(), Error> {
        if len > self.config.max_bytes_per_string {
            return Err(Error::ResourceLimitExceeded);
        }
        Ok(())
    }

    fn check_byte_budget(&self, len: u64) -> Result<(), Error> {
        if len > self.remaining_byte_budget {
            return Err(Error::ResourceLimitExceeded);
        }
        Ok(())
    }

    fn check_collection_length(&self, len: u64) -> Result<(), Error> {
        if len > self.config.max_collection_members {
            return Err(Error::ResourceLimitExceeded);
        }
        Ok(())
    }

    fn consume_item_budget(&mut self, len: u64) -> Result<(), Error> {
        // Ensure budget is deducted based on declared length for collections upfront
        if len > self.remaining_item_budget {
            return Err(Error::ResourceLimitExceeded);
        }
        self.remaining_item_budget -= len;
        Ok(())
    }
}

pub fn decode(data: &[u8]) -> Result<CborValue, Error> {
    let mut decoder = Decoder::new(data, DecoderConfig::default())?;
    decoder.decode()
}

pub fn canonicalize(value: &CborValue) -> Result<Vec<u8>, Error> {
    encode(value)
}

/// Desserializa um slice JSON de forma estrita, rejeitando chaves duplicadas recursivamente
/// em paridade semântica com `from_canonical_cbor`.
pub fn from_strict_json_slice<T: serde::de::DeserializeOwned>(
    slice: &[u8],
) -> Result<T, CanonicalError> {
    let mut key_error: Option<CanonicalError> = None;
    let mut deserializer = serde_json::Deserializer::from_slice(slice);

    let scan_result = serde::de::DeserializeSeed::deserialize(
        StrictJsonKeyChecker {
            key_error: &mut key_error,
        },
        &mut deserializer,
    );

    if let Some(err) = key_error {
        return Err(err);
    }
    scan_result.map_err(|err| CanonicalError::InvalidJson(err.to_string()))?;
    deserializer
        .end()
        .map_err(|err| CanonicalError::InvalidJson(err.to_string()))?;

    serde_json::from_slice(slice).map_err(|err| CanonicalError::InvalidJson(err.to_string()))
}

struct StrictJsonKeyChecker<'a> {
    key_error: &'a mut Option<CanonicalError>,
}

impl<'de> serde::de::DeserializeSeed<'de> for StrictJsonKeyChecker<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for StrictJsonKeyChecker<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("qualquer valor JSON válido sem chaves duplicadas")
    }

    fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i128<E>(self, _value: i128) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u128<E>(self, _value: u128) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_str<E>(self, _value: &str) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_string<E>(self, _value: String) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_bytes<E>(self, _value: &[u8]) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_byte_buf<E>(self, _value: Vec<u8>) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        while seq
            .next_element_seed(StrictJsonKeyChecker {
                key_error: self.key_error,
            })?
            .is_some()
        {}
        Ok(())
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        let mut seen: HashMap<String, String> = HashMap::new();
        while let Some(key) = map.next_key::<String>()? {
            let norm_key: String = key.nfc().collect();
            if let Some(existing_raw) = seen.get(&norm_key) {
                if existing_raw == &key {
                    *self.key_error = Some(CanonicalError::DuplicateJsonKey(norm_key));
                    return Err(serde::de::Error::custom("chave JSON duplicada"));
                }
                *self.key_error = Some(CanonicalError::NfcKeyCollision(norm_key));
                return Err(serde::de::Error::custom("colisão Unicode NFC"));
            }
            seen.insert(norm_key, key);
            map.next_value_seed(StrictJsonKeyChecker {
                key_error: self.key_error,
            })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoder_rejects_non_negative_in_negative_variant() {
        assert_eq!(encode(&CborValue::Negative(0)), Err(Error::InvalidEncoding));
        assert_eq!(encode(&CborValue::Negative(1)), Err(Error::InvalidEncoding));
        assert_eq!(
            encode(&CborValue::Negative(i64::MAX)),
            Err(Error::InvalidEncoding)
        );
    }

    #[test]
    fn negative_boundary_values_roundtrip() {
        for v in [-1i64, -24, -25, -256, -65536, i64::MIN] {
            let encoded = encode(&CborValue::Negative(v)).expect("valid negative integer");
            let decoded = decode(&encoded).expect("valid negative CBOR must decode");
            assert_eq!(decoded, CborValue::Negative(v));
        }
    }

    #[test]
    fn rfc8949_bytewise_map_key_ordering() {
        // RFC 8949 §4.2.1 example:
        // Unsigned(1000) -> 0x19 0x03 0xe8 (3 bytes, starts with 0x19)
        // Negative(-1)   -> 0x20           (1 byte, starts with 0x20)
        // Text("a")      -> 0x61 0x61      (2 bytes, starts with 0x61)
        // RFC 8949 bytewise order: 0x1903e8 < 0x20 < 0x6161
        // (RFC 7049 length-first would wrongly order: 0x20, 0x6161, 0x1903e8)
        let mut map = BTreeMap::new();
        map.insert(CborValue::Text("a".into()), CborValue::Unsigned(3));
        map.insert(CborValue::Negative(-1), CborValue::Unsigned(2));
        map.insert(CborValue::Unsigned(1000), CborValue::Unsigned(1));

        let encoded = encode(&CborValue::Map(map.clone())).expect("encode map");
        let expected: Vec<u8> = vec![
            0xa3, // map(3)
            0x19, 0x03, 0xe8, 0x01, // 1000: 1
            0x20, 0x02, // -1: 2
            0x61, b'a', 0x03, // "a": 3
        ];
        assert_eq!(encoded, expected);
        assert_eq!(decode(&encoded).unwrap(), CborValue::Map(map));

        // RFC 7049 length-first order MUST be rejected by the decoder!
        let rfc7049_ordered: Vec<u8> = vec![
            0xa3, // map(3)
            0x20, 0x02, // -1: 2 (len 1)
            0x61, b'a', 0x03, // "a": 3 (len 2)
            0x19, 0x03, 0xe8, 0x01, // 1000: 1 (len 3)
        ];
        assert_eq!(decode(&rfc7049_ordered), Err(Error::NonCanonicalMapOrder));
    }

    #[test]
    fn decoder_rejects_floats_tags_indefinite_non_shortest_and_trailing() {
        // Float64 (MT 7, additional 27)
        let float64 = vec![0xfb, 0x3f, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        assert_eq!(decode(&float64), Err(Error::ForbiddenType));

        // Float32 (MT 7, additional 26)
        let float32 = vec![0xfa, 0x3f, 0x80, 0x00, 0x00];
        assert_eq!(decode(&float32), Err(Error::ForbiddenType));

        // Tag (MT 6)
        let tagged = vec![0xc0, 0x60];
        assert_eq!(decode(&tagged), Err(Error::ForbiddenType));

        // Indefinite-length array
        let indef_arr = vec![0x9f, 0xff];
        assert_eq!(decode(&indef_arr), Err(Error::InvalidEncoding));

        // Non-shortest encoding for unsigned 1 (0x18 0x01 instead of 0x01)
        let non_shortest = vec![0x18, 0x01];
        assert_eq!(decode(&non_shortest), Err(Error::NotShortestEncoding));

        // Duplicate map keys
        let dup_map = vec![0xa2, 0x01, 0x00, 0x01, 0x01];
        assert_eq!(decode(&dup_map), Err(Error::DuplicateKey));

        // Trailing bytes
        let trailing = vec![0x01, 0x02];
        assert_eq!(decode(&trailing), Err(Error::TrailingBytes));

        // Negative integer out of i64 range (val = i64::MAX + 1 = 0x8000_0000_0000_0000)
        let neg_oob = vec![0x3b, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        assert_eq!(decode(&neg_oob), Err(Error::InvalidEncoding));
    }

    #[test]
    fn native_serializer_rejects_floats_and_encodes_bytes_as_mt2() {
        assert_eq!(to_vec(&1.5f64), Err(Error::ForbiddenType));
        assert_eq!(to_vec(&1.5f32), Err(Error::ForbiddenType));

        let val = to_cbor_value(&-42i64).unwrap();
        assert_eq!(val, CborValue::Negative(-42));
        let bytes = to_vec(&-42i64).unwrap();
        assert_eq!(decode(&bytes).unwrap(), CborValue::Negative(-42));
    }

    #[test]
    fn strict_json_accepts_valid_and_sibling_keys() {
        let input = br#"{"left":{"k":1},"right":{"k":2},"items":[{"id":1},{"id":2}]}"#;
        let parsed: serde_json::Value = from_strict_json_slice(input).expect("JSON válido");
        assert_eq!(parsed["left"]["k"], 1);
        assert_eq!(parsed["right"]["k"], 2);
        assert_eq!(parsed["items"][1]["id"], 2);
    }

    #[test]
    fn strict_json_rejects_duplicate_keys_recursively_and_unicode_escapes() {
        let top_dup = br#"{"a":1,"a":2}"#;
        assert_eq!(
            from_strict_json_slice::<serde_json::Value>(top_dup),
            Err(CanonicalError::DuplicateJsonKey("a".to_string()))
        );

        let nested_dup = br#"{"outer":{"inner":1,"inner":2}}"#;
        assert_eq!(
            from_strict_json_slice::<serde_json::Value>(nested_dup),
            Err(CanonicalError::DuplicateJsonKey("inner".to_string()))
        );

        let array_dup = br#"{"items":[{"x":1},{"y":2,"y":3}]}"#;
        assert_eq!(
            from_strict_json_slice::<serde_json::Value>(array_dup),
            Err(CanonicalError::DuplicateJsonKey("y".to_string()))
        );

        let escaped_dup = br#"{"a":1,"\u0061":2}"#;
        assert_eq!(
            from_strict_json_slice::<serde_json::Value>(escaped_dup),
            Err(CanonicalError::DuplicateJsonKey("a".to_string()))
        );

        let trailing = br#"{"a":1} {"b":2}"#;
        assert!(matches!(
            from_strict_json_slice::<serde_json::Value>(trailing),
            Err(CanonicalError::InvalidJson(_))
        ));

        let malformed = br#"{"a": "#;
        assert!(matches!(
            from_strict_json_slice::<serde_json::Value>(malformed),
            Err(CanonicalError::InvalidJson(_))
        ));
    }

    #[test]
    fn strict_json_rejects_nfc_key_collisions() {
        let nfc_dup = br#"{"caf\u00e9":1,"cafe\u0301":2}"#;
        let err = from_strict_json_slice::<serde_json::Value>(nfc_dup)
            .expect_err("colisão Unicode NFC deve ser rejeitada");
        assert_eq!(
            err,
            CanonicalError::NfcKeyCollision("caf\u{00e9}".to_string())
        );
        assert!(
            err.to_string().contains("colisão Unicode NFC"),
            "mensagem de erro deve indicar colisão Unicode NFC: {err}"
        );

        let reversed_nfc = "{\"cafe\u{0301}\":1,\"caf\u{00e9}\":2}";
        assert_eq!(
            from_strict_json_slice::<serde_json::Value>(reversed_nfc.as_bytes()),
            Err(CanonicalError::NfcKeyCollision("caf\u{00e9}".to_string()))
        );

        let literal_nfd_dup = "{\"cafe\u{0301}\":1,\"cafe\u{0301}\":2}";
        assert_eq!(
            from_strict_json_slice::<serde_json::Value>(literal_nfd_dup.as_bytes()),
            Err(CanonicalError::DuplicateJsonKey("caf\u{00e9}".to_string()))
        );
    }
}
