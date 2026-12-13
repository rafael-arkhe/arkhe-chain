//! L4 governance compatibility layer (`compat-l4` feature).
//!
//! Provides `hash_blake3`, keyed `hash_domain`, and strict RFC 8949 canonical CBOR
//! (`to_canonical_cbor` / `from_canonical_cbor`) matching the legacy L4 governance
//! surface used by `arkhe-ann-spec`, `arkhe-ann-py`, and `arkhe-openclaw`.

use crate::error::CoreCompatError;
use crate::Digest32;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const DOMAIN_KEY_PREFIX: &[u8] = b"ARKHE:DOMAIN_KEY:v1:";

/// Computes an unkeyed BLAKE3 digest of `data`.
pub fn hash_blake3(data: &[u8]) -> Digest32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(data);
    Digest32(*hasher.finalize().as_bytes())
}

/// Computes a **keyed** domain-separated BLAKE3 digest compatible with L4 governance crates.
///
/// Key derivation:
/// `key = BLAKE3(b"ARKHE:DOMAIN_KEY:v1:" || domain.as_bytes())`
/// `digest = BLAKE3_keyed(key, data)`
///
/// # Distinction from `Digest32::blake3`
/// Unlike [`Digest32::blake3`], which computes unkeyed `BLAKE3(domain || payload)` for kernel
/// objects, `hash_domain` uses `blake3::Hasher::new_keyed` with a derived domain key.
/// These two functions produce **different digests** for the same inputs and must never be
/// used interchangeably.
pub fn hash_domain(domain: &str, data: &[u8]) -> Digest32 {
    let mut hasher = blake3::Hasher::new_keyed(&derive_domain_key(domain));
    hasher.update(data);
    Digest32(*hasher.finalize().as_bytes())
}

fn derive_domain_key(domain: &str) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_KEY_PREFIX);
    hasher.update(domain.as_bytes());
    *hasher.finalize().as_bytes()
}

/// Serializes `value` into strict RFC 8949 canonical CBOR bytes.
///
/// Supports unsigned integers, negative integers (down to `i64::MIN`), byte strings,
/// UTF-8 text strings, arrays, maps (sorted in RFC 8949 §4.2.1 bytewise lexicographical
/// key order), booleans, and null. Rejects floating-point numbers, CBOR tags, and
/// duplicate map keys.
pub fn to_canonical_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>, CoreCompatError> {
    let cval = ciborium::Value::serialized(value)
        .map_err(|e| CoreCompatError::Serialization(e.to_string()))?;
    let canonical_val = ciborium_to_canonical(cval)?;
    encode_canonical(&canonical_val)
}

/// Strictly validates RFC 8949 canonical CBOR bytes and deserializes `T`.
///
/// Enforces shortest integer/length encodings, RFC 8949 §4.2.1 bytewise strictly increasing
/// map keys, no duplicate keys, no floating-point numbers, no CBOR tags, no indefinite
/// lengths, valid UTF-8 text, resource bounds, and no trailing bytes.
pub fn from_canonical_cbor<T: for<'a> Deserialize<'a>>(bytes: &[u8]) -> Result<T, CoreCompatError> {
    validate_canonical_cbor(bytes)?;
    ciborium::de::from_reader(bytes).map_err(|e| CoreCompatError::Deserialization(e.to_string()))
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum CborValue {
    Unsigned(u64),
    Negative(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CborValue>),
    Map(BTreeMap<CborValue, CborValue>),
    Bool(bool),
    Null,
}

fn ciborium_to_canonical(val: ciborium::Value) -> Result<CborValue, CoreCompatError> {
    match val {
        ciborium::Value::Integer(int) => {
            let n = i128::from(int);
            if n >= 0 {
                let u = u64::try_from(n).map_err(|_| {
                    CoreCompatError::Serialization("unsigned integer overflow".into())
                })?;
                Ok(CborValue::Unsigned(u))
            } else {
                let i = i64::try_from(n).map_err(|_| {
                    CoreCompatError::Serialization("negative integer underflow".into())
                })?;
                Ok(CborValue::Negative(i))
            }
        }
        ciborium::Value::Bytes(b) => Ok(CborValue::Bytes(b)),
        ciborium::Value::Text(s) => Ok(CborValue::Text(s)),
        ciborium::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(ciborium_to_canonical(item)?);
            }
            Ok(CborValue::Array(out))
        }
        ciborium::Value::Map(entries) => {
            let mut map = BTreeMap::new();
            for (k, v) in entries {
                let ck = ciborium_to_canonical(k)?;
                let cv = ciborium_to_canonical(v)?;
                if map.insert(ck, cv).is_some() {
                    return Err(CoreCompatError::Serialization(
                        "duplicate CBOR map key".into(),
                    ));
                }
            }
            Ok(CborValue::Map(map))
        }
        ciborium::Value::Bool(b) => Ok(CborValue::Bool(b)),
        ciborium::Value::Null => Ok(CborValue::Null),
        ciborium::Value::Float(_) => Err(CoreCompatError::Serialization(
            "floating point values are forbidden in canonical CBOR".into(),
        )),
        ciborium::Value::Tag(_, _) => Err(CoreCompatError::Serialization(
            "CBOR tags are forbidden in canonical CBOR".into(),
        )),
        _ => Err(CoreCompatError::Serialization(
            "unsupported CBOR value".into(),
        )),
    }
}

fn encode_canonical(value: &CborValue) -> Result<Vec<u8>, CoreCompatError> {
    let mut out = Vec::new();
    encode_value(value, &mut out)?;
    Ok(out)
}

fn encode_value(value: &CborValue, out: &mut Vec<u8>) -> Result<(), CoreCompatError> {
    match value {
        CborValue::Unsigned(v) => encode_head(0, *v, out),
        CborValue::Negative(v) => {
            if *v >= 0 {
                return Err(CoreCompatError::Serialization(
                    "invalid non-negative value in negative integer variant".into(),
                ));
            }
            let encoded = (-1i128 - (*v as i128)) as u64;
            encode_head(1, encoded, out);
        }
        CborValue::Bytes(b) => {
            encode_head(2, b.len() as u64, out);
            out.extend_from_slice(b);
        }
        CborValue::Text(s) => {
            encode_head(3, s.len() as u64, out);
            out.extend_from_slice(s.as_bytes());
        }
        CborValue::Array(items) => {
            encode_head(4, items.len() as u64, out);
            for item in items {
                encode_value(item, out)?;
            }
        }
        CborValue::Map(map) => {
            encode_head(5, map.len() as u64, out);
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
                    return Err(CoreCompatError::Serialization(
                        "duplicate CBOR map key".into(),
                    ));
                }
            }
            for (ek, ev) in entries {
                out.extend_from_slice(&ek);
                out.extend_from_slice(&ev);
            }
        }
        CborValue::Bool(false) => out.push(0xf4),
        CborValue::Bool(true) => out.push(0xf5),
        CborValue::Null => out.push(0xf6),
    }
    Ok(())
}

fn encode_head(major: u8, val: u64, out: &mut Vec<u8>) {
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

const MAX_TOTAL_INPUT_BYTES: u64 = 1024 * 1024;
const MAX_BYTES_PER_STRING: u64 = 512 * 1024;
const MAX_COLLECTION_MEMBERS: u64 = 4096;
const MAX_NESTING_DEPTH: u32 = 64;
const MAX_ITEM_BUDGET: u64 = 1_000_000;

struct StrictDecoder<'a> {
    data: &'a [u8],
    pos: usize,
    remaining_item_budget: u64,
    remaining_byte_budget: u64,
    current_depth: u32,
}

fn validate_canonical_cbor(data: &[u8]) -> Result<(), CoreCompatError> {
    if data.len() as u64 > MAX_TOTAL_INPUT_BYTES {
        return Err(CoreCompatError::Deserialization(
            "CBOR decoder resource limit exceeded".into(),
        ));
    }
    let mut decoder = StrictDecoder {
        data,
        pos: 0,
        remaining_item_budget: MAX_ITEM_BUDGET,
        remaining_byte_budget: data.len() as u64,
        current_depth: 0,
    };
    decoder.validate_item()?;
    if decoder.pos != decoder.data.len() {
        return Err(CoreCompatError::Deserialization(
            "trailing bytes after canonical CBOR item".into(),
        ));
    }
    Ok(())
}

impl<'a> StrictDecoder<'a> {
    fn validate_item(&mut self) -> Result<(), CoreCompatError> {
        if self.pos >= self.data.len() {
            return Err(CoreCompatError::Deserialization(
                "unexpected end of CBOR input".into(),
            ));
        }
        self.remaining_byte_budget =
            self.remaining_byte_budget.checked_sub(1).ok_or_else(|| {
                CoreCompatError::Deserialization("CBOR decoder resource limit exceeded".into())
            })?;

        let initial = self.data[self.pos];
        self.pos += 1;
        let major = initial >> 5;
        let additional = initial & 0x1f;

        match major {
            0 => {
                let _ = self.read_val(additional)?;
                Ok(())
            }
            1 => {
                let val = self.read_val(additional)?;
                if val > i64::MAX as u64 {
                    return Err(CoreCompatError::Deserialization(
                        "negative integer out of i64 range".into(),
                    ));
                }
                Ok(())
            }
            2 => {
                let len = self.read_val(additional)?;
                self.check_string_and_byte_budget(len)?;
                let _ = self.read_bytes(len as usize)?;
                Ok(())
            }
            3 => {
                let len = self.read_val(additional)?;
                self.check_string_and_byte_budget(len)?;
                let raw = self.read_bytes(len as usize)?;
                std::str::from_utf8(raw).map_err(|_| {
                    CoreCompatError::Deserialization("invalid UTF-8 in CBOR text".into())
                })?;
                Ok(())
            }
            4 => {
                let len = self.read_val(additional)?;
                self.check_collection_and_budget(len, len)?;
                self.current_depth += 1;
                if self.current_depth > MAX_NESTING_DEPTH {
                    return Err(CoreCompatError::Deserialization(
                        "CBOR nesting depth limit exceeded".into(),
                    ));
                }
                for _ in 0..len {
                    self.validate_item()?;
                }
                self.current_depth -= 1;
                Ok(())
            }
            5 => {
                let len = self.read_val(additional)?;
                let budget_cost = len.checked_mul(2).ok_or_else(|| {
                    CoreCompatError::Deserialization("CBOR decoder resource limit exceeded".into())
                })?;
                self.check_collection_and_budget(len, budget_cost)?;
                self.current_depth += 1;
                if self.current_depth > MAX_NESTING_DEPTH {
                    return Err(CoreCompatError::Deserialization(
                        "CBOR nesting depth limit exceeded".into(),
                    ));
                }
                let mut last_key_encoded: Option<&'a [u8]> = None;
                for _ in 0..len {
                    let key_start = self.pos;
                    self.validate_item()?;
                    let key_bytes = &self.data[key_start..self.pos];
                    if let Some(last) = last_key_encoded {
                        match last.cmp(key_bytes) {
                            std::cmp::Ordering::Greater => {
                                return Err(CoreCompatError::Deserialization(
                                    "CBOR map keys violate RFC 8949 §4.2.1 bytewise order".into(),
                                ));
                            }
                            std::cmp::Ordering::Equal => {
                                return Err(CoreCompatError::Deserialization(
                                    "duplicate map key in CBOR map".into(),
                                ));
                            }
                            std::cmp::Ordering::Less => {}
                        }
                    }
                    last_key_encoded = Some(key_bytes);
                    self.validate_item()?;
                }
                self.current_depth -= 1;
                Ok(())
            }
            6 => Err(CoreCompatError::Deserialization(
                "CBOR tags are forbidden in canonical CBOR".into(),
            )),
            7 => match additional {
                20..=22 => Ok(()),
                25..=27 => Err(CoreCompatError::Deserialization(
                    "floating point values are forbidden in canonical CBOR".into(),
                )),
                31 => Err(CoreCompatError::Deserialization(
                    "indefinite-length CBOR items are forbidden".into(),
                )),
                _ => Err(CoreCompatError::Deserialization(
                    "forbidden CBOR simple value".into(),
                )),
            },
            _ => Err(CoreCompatError::Deserialization(
                "invalid CBOR major type".into(),
            )),
        }
    }

    fn read_val(&mut self, additional: u8) -> Result<u64, CoreCompatError> {
        match additional {
            0..=23 => Ok(additional as u64),
            24 => {
                let b = self.read_bytes(1)?;
                let v = b[0] as u64;
                if v < 24 {
                    return Err(CoreCompatError::Deserialization(
                        "non-shortest CBOR integer/length encoding".into(),
                    ));
                }
                Ok(v)
            }
            25 => {
                let b = self.read_bytes(2)?;
                let v = u16::from_be_bytes([b[0], b[1]]) as u64;
                if v <= u8::MAX as u64 {
                    return Err(CoreCompatError::Deserialization(
                        "non-shortest CBOR integer/length encoding".into(),
                    ));
                }
                Ok(v)
            }
            26 => {
                let b = self.read_bytes(4)?;
                let v = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as u64;
                if v <= u16::MAX as u64 {
                    return Err(CoreCompatError::Deserialization(
                        "non-shortest CBOR integer/length encoding".into(),
                    ));
                }
                Ok(v)
            }
            27 => {
                let b = self.read_bytes(8)?;
                let mut arr = [0u8; 8];
                arr.copy_from_slice(b);
                let v = u64::from_be_bytes(arr);
                if v <= u32::MAX as u64 {
                    return Err(CoreCompatError::Deserialization(
                        "non-shortest CBOR integer/length encoding".into(),
                    ));
                }
                Ok(v)
            }
            31 => Err(CoreCompatError::Deserialization(
                "indefinite-length CBOR encoding is forbidden".into(),
            )),
            _ => Err(CoreCompatError::Deserialization(
                "invalid CBOR additional info".into(),
            )),
        }
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], CoreCompatError> {
        let end = self.pos.checked_add(len).ok_or_else(|| {
            CoreCompatError::Deserialization("unexpected end of CBOR input".into())
        })?;
        if end > self.data.len() {
            return Err(CoreCompatError::Deserialization(
                "unexpected end of CBOR input".into(),
            ));
        }
        let b = &self.data[self.pos..end];
        self.pos = end;
        self.remaining_byte_budget = self
            .remaining_byte_budget
            .checked_sub(len as u64)
            .ok_or_else(|| {
                CoreCompatError::Deserialization("CBOR decoder resource limit exceeded".into())
            })?;
        Ok(b)
    }

    fn check_string_and_byte_budget(&self, len: u64) -> Result<(), CoreCompatError> {
        if len > MAX_BYTES_PER_STRING || len > self.remaining_byte_budget {
            return Err(CoreCompatError::Deserialization(
                "CBOR decoder resource limit exceeded".into(),
            ));
        }
        Ok(())
    }

    fn check_collection_and_budget(
        &mut self,
        len: u64,
        budget: u64,
    ) -> Result<(), CoreCompatError> {
        if len > MAX_COLLECTION_MEMBERS || budget > self.remaining_item_budget {
            return Err(CoreCompatError::Deserialization(
                "CBOR decoder resource limit exceeded".into(),
            ));
        }
        self.remaining_item_budget -= budget;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_blake3_matches_direct_blake3() {
        let data = b"hello arkhe compat-l4";
        let expected = Digest32(*blake3::hash(data).as_bytes());
        assert_eq!(hash_blake3(data), expected);
    }

    #[test]
    fn hash_domain_uses_keyed_derivation_and_differs_from_digest_blake3() {
        let domain = "ARKHE:OPENCLAW:PROPOSAL:v1";
        let payload = b"canonical-payload";

        let mut key_hasher = blake3::Hasher::new();
        key_hasher.update(b"ARKHE:DOMAIN_KEY:v1:");
        key_hasher.update(domain.as_bytes());
        let expected_key = *key_hasher.finalize().as_bytes();

        let mut expected_hasher = blake3::Hasher::new_keyed(&expected_key);
        expected_hasher.update(payload);
        let expected = Digest32(*expected_hasher.finalize().as_bytes());

        let actual = hash_domain(domain, payload);
        assert_eq!(actual, expected);
        // Must NOT match unkeyed concatenation Digest32::blake3(domain, payload).
        assert_ne!(actual, Digest32::blake3(domain.as_bytes(), payload));
    }

    #[test]
    fn canonical_cbor_roundtrip_negative_integers_and_structs() {
        #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
        struct NegativeSample {
            z: i64,
            a: i64,
            min: i64,
            digest: Digest32,
        }

        for v in [-1i64, -24, -25, -256, -65536, i64::MIN] {
            let bytes = to_canonical_cbor(&v).expect("encode negative integer");
            let decoded: i64 = from_canonical_cbor(&bytes).expect("decode negative integer");
            assert_eq!(decoded, v);
        }

        let sample = NegativeSample {
            z: -1,
            a: -65536,
            min: i64::MIN,
            digest: hash_blake3(b"sample"),
        };
        let encoded = to_canonical_cbor(&sample).expect("encode struct");
        let decoded: NegativeSample = from_canonical_cbor(&encoded).expect("decode struct");
        assert_eq!(decoded, sample);
    }

    #[test]
    fn canonical_cbor_enforces_rfc8949_bytewise_map_order() {
        let mut map = BTreeMap::new();
        map.insert("bb", 1u64);
        map.insert("a", 2u64);
        let encoded = to_canonical_cbor(&map).expect("encode map");
        // "a" (0x61 0x61) sorts before "bb" (0x62 0x62 0x62)
        assert_eq!(
            encoded,
            vec![0xa2, 0x61, b'a', 0x02, 0x62, b'b', b'b', 0x01]
        );
        let decoded: BTreeMap<String, u64> = from_canonical_cbor(&encoded).expect("decode map");
        assert_eq!(decoded.get("a"), Some(&2));
        assert_eq!(decoded.get("bb"), Some(&1));

        // RFC 7049 length-first order must be rejected (1000=0x1903e8 < -1=0x20 < "a"=0x6161)
        let rfc7049_ordered: Vec<u8> =
            vec![0xa3, 0x20, 0x02, 0x61, b'a', 0x03, 0x19, 0x03, 0xe8, 0x01];
        assert!(from_canonical_cbor::<ciborium::Value>(&rfc7049_ordered).is_err());
    }

    #[test]
    fn canonical_cbor_rejects_floats_tags_duplicates_non_shortest_and_trailing() {
        // Serializer rejects floats
        assert!(to_canonical_cbor(&1.5f64).is_err());
        assert!(to_canonical_cbor(&1.5f32).is_err());

        // Serializer rejects CBOR tags and duplicate keys
        let tagged_val = ciborium::Value::Tag(0, Box::new(ciborium::Value::Text("x".into())));
        assert!(to_canonical_cbor(&tagged_val).is_err());

        let dup_map_val = ciborium::Value::Map(vec![
            (
                ciborium::Value::Text("k".into()),
                ciborium::Value::Integer(1.into()),
            ),
            (
                ciborium::Value::Text("k".into()),
                ciborium::Value::Integer(2.into()),
            ),
        ]);
        assert!(to_canonical_cbor(&dup_map_val).is_err());

        // Decoder rejects floats (f64, f32), tags, duplicate keys, non-shortest, indefinite, trailing
        let float64 = [0xfb, 0x3f, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        assert!(from_canonical_cbor::<f64>(&float64).is_err());

        let float32 = [0xfa, 0x3f, 0x80, 0x00, 0x00];
        assert!(from_canonical_cbor::<f32>(&float32).is_err());

        let tagged = [0xc0, 0x60];
        assert!(from_canonical_cbor::<String>(&tagged).is_err());

        let dup_map = [0xa2, 0x01, 0x00, 0x01, 0x01];
        assert!(from_canonical_cbor::<BTreeMap<u64, u64>>(&dup_map).is_err());

        let non_shortest = [0x18, 0x01];
        assert!(from_canonical_cbor::<u64>(&non_shortest).is_err());

        let indef_arr = [0x9f, 0xff];
        assert!(from_canonical_cbor::<Vec<u64>>(&indef_arr).is_err());

        let trailing = [0x01, 0x02];
        assert!(from_canonical_cbor::<u64>(&trailing).is_err());
    }
}
