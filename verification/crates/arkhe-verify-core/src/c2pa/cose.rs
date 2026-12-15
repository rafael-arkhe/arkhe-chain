//! Offline, deterministic RFC 9052 COSE_Sign1 and RFC 5280 X.509 certificate chain
//! validation for standard C2PA claims.
//!
//! Supported COSE algorithms:
//! - `-7` (ES256: ECDSA with P-256 and SHA-256, 64-byte raw r||s signature)
//! - `-35` (ES384: ECDSA with P-384 and SHA-384, 96-byte raw r||s signature)
//! - `-8` (EdDSA: Ed25519, 64-byte signature)
//! - `-37` (PS256: RSASSA-PSS with SHA-256)
//!
//! No ambient clock, network access, or implicit OS trust store is ever used.

use crate::error::VerifyError;
use const_oid::ObjectIdentifier;
use der::{asn1::BitString, referenced::OwnedToRef, Decode, Encode, Tag};
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey as Ed25519VerifyingKey};
use p256::ecdsa::{
    signature::Verifier as _, Signature as P256Signature, VerifyingKey as P256VerifyingKey,
};
use p384::ecdsa::{Signature as P384Signature, VerifyingKey as P384VerifyingKey};
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::RsaPublicKey;
use sha2::{Sha256, Sha384, Sha512};
use spki::SubjectPublicKeyInfoRef;
use x509_cert::{
    ext::pkix::{BasicConstraints, KeyUsage, KeyUsages},
    Certificate,
};

pub const COSE_ALG_ES256: i64 = -7;
pub const COSE_ALG_EDDSA: i64 = -8;
pub const COSE_ALG_ES384: i64 = -35;
pub const COSE_ALG_PS256: i64 = -37;

const COSE_TAG_SIGN1: u64 = 18;
const COSE_HEADER_ALG: i64 = 1;
const COSE_HEADER_X5CHAIN: i64 = 33;

pub const MAX_COSE_BYTES: usize = 128 * 1024;
pub const MAX_ASSET_CBOR_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_CERT_DER_BYTES: usize = 16 * 1024;
pub const MAX_CHAIN_LEN: usize = 8;
pub const MAX_TRUST_ANCHORS: usize = 64;
const MAX_CBOR_DEPTH: usize = 16;
const MAX_CBOR_ITEMS: usize = 256;
const MAX_ASSET_CBOR_ITEMS: usize = 4096;

const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_SECP256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const OID_ECDSA_WITH_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const OID_ECDSA_WITH_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
const OID_RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const OID_RSASSA_PSS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
const OID_SHA256_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const OID_SHA384_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
const OID_SHA512_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");
const OID_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
const OID_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
const OID_COMMON_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CborValue {
    Unsigned(u64),
    Negative(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CborValue>),
    Map(Vec<(CborValue, CborValue)>),
    Tag(u64, Box<CborValue>),
    Null,
    Bool(bool),
}

impl CborValue {
    pub(crate) fn as_i64(&self) -> Option<i64> {
        match *self {
            CborValue::Unsigned(u) => i64::try_from(u).ok(),
            CborValue::Negative(n) => Some(n),
            _ => None,
        }
    }

    pub(crate) fn as_u64(&self) -> Option<u64> {
        match *self {
            CborValue::Unsigned(u) => Some(u),
            _ => None,
        }
    }

    pub(crate) fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            CborValue::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub(crate) fn as_text(&self) -> Option<&str> {
        match self {
            CborValue::Text(s) => Some(s),
            _ => None,
        }
    }

    pub(crate) fn as_array(&self) -> Option<&[CborValue]> {
        match self {
            CborValue::Array(a) => Some(a),
            _ => None,
        }
    }

    pub(crate) fn as_map(&self) -> Option<&[(CborValue, CborValue)]> {
        match self {
            CborValue::Map(m) => Some(m),
            _ => None,
        }
    }
}

fn encode_head(major: u8, n: u64, out: &mut Vec<u8>) {
    let base = major << 5;
    match n {
        0..=23 => out.push(base | n as u8),
        24..=0xff => out.extend_from_slice(&[base | 24, n as u8]),
        0x100..=0xffff => {
            out.push(base | 25);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(base | 26);
            out.extend_from_slice(&(n as u32).to_be_bytes());
        }
        _ => {
            out.push(base | 27);
            out.extend_from_slice(&n.to_be_bytes());
        }
    }
}

pub fn encode_cbor(value: &CborValue) -> Vec<u8> {
    let mut out = Vec::new();
    encode_cbor_into(value, &mut out);
    out
}

fn encode_cbor_into(value: &CborValue, out: &mut Vec<u8>) {
    match value {
        CborValue::Unsigned(u) => encode_head(0, *u, out),
        CborValue::Negative(n) => {
            let encoded = (-1i128 - (*n as i128)) as u64;
            encode_head(1, encoded, out);
        }
        CborValue::Bytes(b) => {
            encode_head(2, b.len() as u64, out);
            out.extend_from_slice(b);
        }
        CborValue::Text(s) => {
            let b = s.as_bytes();
            encode_head(3, b.len() as u64, out);
            out.extend_from_slice(b);
        }
        CborValue::Array(items) => {
            encode_head(4, items.len() as u64, out);
            for item in items {
                encode_cbor_into(item, out);
            }
        }
        CborValue::Map(entries) => {
            let mut pairs: Vec<(Vec<u8>, Vec<u8>)> = entries
                .iter()
                .map(|(k, v)| (encode_cbor(k), encode_cbor(v)))
                .collect();
            pairs.sort_by(|a, b| a.0.cmp(&b.0));
            encode_head(5, pairs.len() as u64, out);
            for (k, v) in pairs {
                out.extend_from_slice(&k);
                out.extend_from_slice(&v);
            }
        }
        CborValue::Tag(tag, inner) => {
            encode_head(6, *tag, out);
            encode_cbor_into(inner, out);
        }
        CborValue::Null => out.push(0xf6),
        CborValue::Bool(false) => out.push(0xf4),
        CborValue::Bool(true) => out.push(0xf5),
    }
}

struct CborReader<'a> {
    buf: &'a [u8],
    pos: usize,
    items: usize,
    max_items: usize,
    max_bytes: usize,
    allow_indefinite: bool,
}

impl<'a> CborReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            items: 0,
            max_items: MAX_CBOR_ITEMS,
            max_bytes: MAX_COSE_BYTES,
            allow_indefinite: false,
        }
    }

    fn new_permissive(buf: &'a [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            items: 0,
            max_items: MAX_ASSET_CBOR_ITEMS,
            max_bytes: MAX_ASSET_CBOR_BYTES,
            allow_indefinite: true,
        }
    }

    fn read_u8(&mut self) -> Result<u8, VerifyError> {
        let byte = *self
            .buf
            .get(self.pos)
            .ok_or_else(|| VerifyError::InvalidInput("unexpected end of CBOR input".into()))?;
        self.pos += 1;
        Ok(byte)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], VerifyError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| VerifyError::InvalidInput("CBOR length overflow".into()))?;
        let slice = self.buf.get(self.pos..end).ok_or_else(|| {
            VerifyError::InvalidInput("CBOR byte/text length out of bounds".into())
        })?;
        self.pos = end;
        Ok(slice)
    }

    fn read_arg(&mut self, ai: u8) -> Result<u64, VerifyError> {
        match ai {
            0..=23 => Ok(ai as u64),
            24 => Ok(self.read_u8()? as u64),
            25 => {
                let s = self.read_slice(2)?;
                Ok(u16::from_be_bytes([s[0], s[1]]) as u64)
            }
            26 => {
                let s = self.read_slice(4)?;
                Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]) as u64)
            }
            27 => {
                let s = self.read_slice(8)?;
                Ok(u64::from_be_bytes([
                    s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
                ]))
            }
            _ => Err(VerifyError::InvalidInput(
                "indefinite or reserved CBOR additional info is not permitted".into(),
            )),
        }
    }

    fn decode(&mut self, depth: usize) -> Result<CborValue, VerifyError> {
        if depth > MAX_CBOR_DEPTH {
            return Err(VerifyError::InvalidInput(
                "CBOR nesting depth exceeds limit".into(),
            ));
        }
        self.items += 1;
        if self.items > self.max_items {
            return Err(VerifyError::InvalidInput(
                "CBOR item count exceeds limit".into(),
            ));
        }
        let first = self.read_u8()?;
        let major = first >> 5;
        let ai = first & 0x1f;
        match major {
            0 => Ok(CborValue::Unsigned(self.read_arg(ai)?)),
            1 => {
                let arg = self.read_arg(ai)?;
                let val = -1i128 - (arg as i128);
                let n = i64::try_from(val).map_err(|_| {
                    VerifyError::InvalidInput("CBOR negative int out of range".into())
                })?;
                Ok(CborValue::Negative(n))
            }
            2 => {
                if self.allow_indefinite && ai == 31 {
                    let mut out = Vec::new();
                    loop {
                        let peek = *self.buf.get(self.pos).ok_or_else(|| {
                            VerifyError::InvalidInput("unterminated indefinite CBOR bytes".into())
                        })?;
                        if peek == 0xff {
                            self.pos += 1;
                            break;
                        }
                        let chunk = self.decode(depth + 1)?;
                        let b = chunk.as_bytes().ok_or_else(|| {
                            VerifyError::InvalidInput("indefinite CBOR byte chunk not bytes".into())
                        })?;
                        if out.len().saturating_add(b.len()) > self.max_bytes {
                            return Err(VerifyError::InvalidInput(
                                "CBOR byte string exceeds limit".into(),
                            ));
                        }
                        out.extend_from_slice(b);
                    }
                    return Ok(CborValue::Bytes(out));
                }
                let len = usize::try_from(self.read_arg(ai)?)
                    .map_err(|_| VerifyError::InvalidInput("CBOR bytes length overflow".into()))?;
                if len > self.max_bytes {
                    return Err(VerifyError::InvalidInput(
                        "CBOR byte string exceeds limit".into(),
                    ));
                }
                Ok(CborValue::Bytes(self.read_slice(len)?.to_vec()))
            }
            3 => {
                let len = usize::try_from(self.read_arg(ai)?)
                    .map_err(|_| VerifyError::InvalidInput("CBOR text length overflow".into()))?;
                if len > self.max_bytes {
                    return Err(VerifyError::InvalidInput(
                        "CBOR text string exceeds limit".into(),
                    ));
                }
                let text = std::str::from_utf8(self.read_slice(len)?).map_err(|_| {
                    VerifyError::InvalidInput("CBOR text is not valid UTF-8".into())
                })?;
                Ok(CborValue::Text(text.to_string()))
            }
            4 => {
                if self.allow_indefinite && ai == 31 {
                    let mut items = Vec::new();
                    loop {
                        let peek = *self.buf.get(self.pos).ok_or_else(|| {
                            VerifyError::InvalidInput("unterminated indefinite CBOR array".into())
                        })?;
                        if peek == 0xff {
                            self.pos += 1;
                            break;
                        }
                        if items.len() >= self.max_items {
                            return Err(VerifyError::InvalidInput(
                                "CBOR array exceeds item limit".into(),
                            ));
                        }
                        items.push(self.decode(depth + 1)?);
                    }
                    return Ok(CborValue::Array(items));
                }
                let count = usize::try_from(self.read_arg(ai)?)
                    .map_err(|_| VerifyError::InvalidInput("CBOR array length overflow".into()))?;
                if count > self.max_items {
                    return Err(VerifyError::InvalidInput(
                        "CBOR array exceeds item limit".into(),
                    ));
                }
                let mut items = Vec::with_capacity(count);
                for _ in 0..count {
                    items.push(self.decode(depth + 1)?);
                }
                Ok(CborValue::Array(items))
            }
            5 => {
                if self.allow_indefinite && ai == 31 {
                    let mut entries = Vec::new();
                    loop {
                        let peek = *self.buf.get(self.pos).ok_or_else(|| {
                            VerifyError::InvalidInput("unterminated indefinite CBOR map".into())
                        })?;
                        if peek == 0xff {
                            self.pos += 1;
                            break;
                        }
                        if entries.len() >= self.max_items {
                            return Err(VerifyError::InvalidInput(
                                "CBOR map exceeds item limit".into(),
                            ));
                        }
                        let k = self.decode(depth + 1)?;
                        let v = self.decode(depth + 1)?;
                        entries.push((k, v));
                    }
                    return Ok(CborValue::Map(entries));
                }
                let count = usize::try_from(self.read_arg(ai)?)
                    .map_err(|_| VerifyError::InvalidInput("CBOR map length overflow".into()))?;
                if count > self.max_items {
                    return Err(VerifyError::InvalidInput(
                        "CBOR map exceeds item limit".into(),
                    ));
                }
                let mut entries = Vec::with_capacity(count);
                for _ in 0..count {
                    let k = self.decode(depth + 1)?;
                    let v = self.decode(depth + 1)?;
                    entries.push((k, v));
                }
                Ok(CborValue::Map(entries))
            }
            6 => {
                let tag = self.read_arg(ai)?;
                let inner = self.decode(depth + 1)?;
                Ok(CborValue::Tag(tag, Box::new(inner)))
            }
            7 => match ai {
                20 => Ok(CborValue::Bool(false)),
                21 => Ok(CborValue::Bool(true)),
                22 | 23 => Ok(CborValue::Null),
                25 if self.allow_indefinite => {
                    let _ = self.read_slice(2)?;
                    Ok(CborValue::Null)
                }
                26 if self.allow_indefinite => {
                    let _ = self.read_slice(4)?;
                    Ok(CborValue::Null)
                }
                27 if self.allow_indefinite => {
                    let _ = self.read_slice(8)?;
                    Ok(CborValue::Null)
                }
                _ => Err(VerifyError::Unsupported(
                    "unsupported CBOR simple value or float".into(),
                )),
            },
            _ => unreachable!(),
        }
    }
}

pub fn decode_cbor(bytes: &[u8]) -> Result<CborValue, VerifyError> {
    if bytes.is_empty() || bytes.len() > MAX_COSE_BYTES {
        return Err(VerifyError::InvalidInput(
            "CBOR payload is empty or exceeds maximum size".into(),
        ));
    }
    let mut reader = CborReader::new(bytes);
    let value = reader.decode(0)?;
    if reader.pos != bytes.len() {
        return Err(VerifyError::InvalidInput(
            "trailing bytes after CBOR item".into(),
        ));
    }
    Ok(value)
}

/// Permissive CBOR decoder for embedded C2PA JUMBF boxes (supports indefinite-length
/// containers and optional trailing zero-padding used by C2PA signature boxes).
pub fn decode_cbor_asset(
    bytes: &[u8],
    allow_trailing_zeros: bool,
) -> Result<CborValue, VerifyError> {
    if bytes.is_empty() || bytes.len() > MAX_ASSET_CBOR_BYTES {
        return Err(VerifyError::InvalidInput(
            "C2PA CBOR payload is empty or exceeds maximum size".into(),
        ));
    }
    let mut reader = CborReader::new_permissive(bytes);
    let value = reader.decode(0)?;
    if reader.pos != bytes.len() {
        let trailing = &bytes[reader.pos..];
        if !allow_trailing_zeros || !trailing.iter().all(|&b| b == 0) {
            return Err(VerifyError::InvalidInput(
                "trailing non-zero bytes after C2PA CBOR item".into(),
            ));
        }
    }
    Ok(value)
}

#[derive(Debug, Clone)]
pub struct ParsedCoseSign1 {
    pub protected_raw: Vec<u8>,
    pub alg: i64,
    pub x5chain_der: Vec<Vec<u8>>,
    pub payload: Option<Vec<u8>>,
    pub signature: Vec<u8>,
}

fn find_header(entries: &[(CborValue, CborValue)], label: i64) -> Option<&CborValue> {
    entries
        .iter()
        .find(|(k, _)| k.as_i64() == Some(label))
        .map(|(_, v)| v)
}

fn parse_x5chain_value(val: &CborValue) -> Result<Vec<Vec<u8>>, VerifyError> {
    let certs = match val {
        CborValue::Bytes(single) => vec![single.clone()],
        CborValue::Array(arr) => {
            if arr.is_empty() || arr.len() > MAX_CHAIN_LEN {
                return Err(VerifyError::InvalidInput(
                    "COSE x5chain must contain between 1 and 8 certificates".into(),
                ));
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let bytes = item.as_bytes().ok_or_else(|| {
                    VerifyError::InvalidInput("COSE x5chain entries must be byte strings".into())
                })?;
                out.push(bytes.to_vec());
            }
            out
        }
        _ => {
            return Err(VerifyError::InvalidInput(
                "COSE x5chain must be a DER byte string or array of DER byte strings".into(),
            ));
        }
    };
    for cert in &certs {
        if cert.is_empty() || cert.len() > MAX_CERT_DER_BYTES {
            return Err(VerifyError::InvalidInput(
                "X.509 certificate DER in x5chain is empty or exceeds size limit".into(),
            ));
        }
    }
    Ok(certs)
}

pub fn parse_cose_sign1(cose_bytes: &[u8]) -> Result<ParsedCoseSign1, VerifyError> {
    parse_cose_sign1_inner(cose_bytes, false)
}

/// Parse a COSE_Sign1 structure extracted from a C2PA JUMBF `c2pa.signature` box.
/// Supports both C2PA 2.x (protected `x5chain`) and C2PA 1.x (unprotected `x5chain`)
/// as well as trailing zero-padding in the JUMBF signature box.
pub fn parse_cose_sign1_asset(cose_bytes: &[u8]) -> Result<ParsedCoseSign1, VerifyError> {
    parse_cose_sign1_inner(cose_bytes, true)
}

fn parse_cose_sign1_inner(
    cose_bytes: &[u8],
    asset_mode: bool,
) -> Result<ParsedCoseSign1, VerifyError> {
    let root = if asset_mode {
        decode_cbor_asset(cose_bytes, true)?
    } else {
        decode_cbor(cose_bytes)?
    };
    let array = match root {
        CborValue::Tag(COSE_TAG_SIGN1, inner) => match *inner {
            CborValue::Array(a) => a,
            _ => {
                return Err(VerifyError::InvalidInput(
                    "COSE_Sign1 tag 18 must wrap a 4-element array".into(),
                ));
            }
        },
        CborValue::Array(a) => a,
        _ => {
            return Err(VerifyError::InvalidInput(
                "COSE_Sign1 must be a CBOR array or tag-18 array".into(),
            ));
        }
    };
    if array.len() != 4 {
        return Err(VerifyError::InvalidInput(
            "COSE_Sign1 array must have exactly 4 elements".into(),
        ));
    }

    let protected_raw = array[0]
        .as_bytes()
        .ok_or_else(|| {
            VerifyError::InvalidInput("COSE_Sign1 protected header must be bytes".into())
        })?
        .to_vec();
    if protected_raw.is_empty() {
        return Err(VerifyError::InvalidInput(
            "COSE_Sign1 protected header must not be empty".into(),
        ));
    }
    let unprotected = array[1].as_map().ok_or_else(|| {
        VerifyError::InvalidInput("COSE_Sign1 unprotected header must be a map".into())
    })?;
    let payload = match &array[2] {
        CborValue::Null => None,
        CborValue::Bytes(b) => Some(b.clone()),
        _ => {
            return Err(VerifyError::InvalidInput(
                "COSE_Sign1 payload must be null (detached) or bytes".into(),
            ));
        }
    };
    let signature = array[3]
        .as_bytes()
        .ok_or_else(|| VerifyError::InvalidInput("COSE_Sign1 signature must be bytes".into()))?
        .to_vec();

    let protected_val = if asset_mode {
        decode_cbor_asset(&protected_raw, false)?
    } else {
        decode_cbor(&protected_raw)?
    };
    let protected_map = protected_val.as_map().ok_or_else(|| {
        VerifyError::InvalidInput("COSE_Sign1 protected header bytes must decode to a map".into())
    })?;

    // Reject duplicate keys in protected header
    let mut seen_keys = std::collections::BTreeSet::new();
    for (k, _) in protected_map {
        if let Some(id) = k.as_i64() {
            if !seen_keys.insert(id) {
                return Err(VerifyError::InvalidInput(
                    "duplicate header label in COSE_Sign1 protected header".into(),
                ));
            }
        }
    }

    let alg = find_header(protected_map, COSE_HEADER_ALG)
        .and_then(CborValue::as_i64)
        .ok_or_else(|| {
            VerifyError::InvalidInput(
                "COSE_Sign1 protected header missing integer alg (label 1)".into(),
            )
        })?;

    let protected_x5chain = find_header(protected_map, COSE_HEADER_X5CHAIN);
    let unprotected_x5chain = find_header(unprotected, COSE_HEADER_X5CHAIN);

    let x5chain_val = if asset_mode {
        match (protected_x5chain, unprotected_x5chain) {
            (Some(v), None) => v,
            (None, Some(v)) => v,
            (Some(_), Some(_)) => {
                return Err(VerifyError::InvalidInput(
                    "COSE_Sign1 x5chain (label 33) must not appear in both protected and unprotected headers".into(),
                ));
            }
            (None, None) => {
                return Err(VerifyError::InvalidInput(
                    "COSE_Sign1 missing x5chain (label 33)".into(),
                ));
            }
        }
    } else {
        // Per C2PA 2.x, x5chain (label 33) must be in the protected header and not duplicated in unprotected.
        if unprotected_x5chain.is_some() {
            return Err(VerifyError::InvalidInput(
                "COSE_Sign1 x5chain (label 33) must reside in protected header only".into(),
            ));
        }
        protected_x5chain.ok_or_else(|| {
            VerifyError::InvalidInput(
                "COSE_Sign1 protected header missing x5chain (label 33)".into(),
            )
        })?
    };
    let x5chain_der = parse_x5chain_value(x5chain_val)?;

    Ok(ParsedCoseSign1 {
        protected_raw,
        alg,
        x5chain_der,
        payload,
        signature,
    })
}

/// RFC 9052 §4.4 Sig_structure = ["Signature1", body_protected, external_aad, payload]
pub fn cose_sig_structure(protected_raw: &[u8], payload: &[u8]) -> Vec<u8> {
    encode_cbor(&CborValue::Array(vec![
        CborValue::Text("Signature1".into()),
        CborValue::Bytes(protected_raw.to_vec()),
        CborValue::Bytes(Vec::new()),
        CborValue::Bytes(payload.to_vec()),
    ]))
}

pub fn alg_name(alg: i64) -> Option<&'static str> {
    match alg {
        COSE_ALG_ES256 => Some("ES256"),
        COSE_ALG_ES384 => Some("ES384"),
        COSE_ALG_EDDSA => Some("EdDSA"),
        COSE_ALG_PS256 => Some("PS256"),
        _ => None,
    }
}

fn verify_cose_sig_with_spki(
    alg: i64,
    spki: SubjectPublicKeyInfoRef<'_>,
    sig_structure: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    match alg {
        COSE_ALG_ES256 => {
            if spki.algorithm.oid != OID_EC_PUBLIC_KEY {
                return Err("leaf certificate public key is not EC (required for ES256)".into());
            }
            let curve_oid: ObjectIdentifier = spki
                .algorithm
                .parameters
                .ok_or_else(|| "EC public key missing curve parameter".to_string())?
                .decode_as()
                .map_err(|_| "EC public key curve parameter is not a valid OID".to_string())?;
            if curve_oid != OID_SECP256R1 {
                return Err("leaf certificate EC curve is not P-256 (secp256r1)".into());
            }
            let key_bytes = spki
                .subject_public_key
                .as_bytes()
                .ok_or_else(|| "leaf EC public key bitstring is malformed".to_string())?;
            let vk = P256VerifyingKey::from_sec1_bytes(key_bytes)
                .map_err(|_| "leaf P-256 public key is invalid".to_string())?;
            let sig = P256Signature::from_slice(signature)
                .map_err(|_| "COSE ES256 signature must be 64-byte raw r||s".to_string())?;
            vk.verify(sig_structure, &sig)
                .map_err(|_| "COSE_Sign1 ES256 signature verification failed".to_string())
        }
        COSE_ALG_ES384 => {
            if spki.algorithm.oid != OID_EC_PUBLIC_KEY {
                return Err("leaf certificate public key is not EC (required for ES384)".into());
            }
            let curve_oid: ObjectIdentifier = spki
                .algorithm
                .parameters
                .ok_or_else(|| "EC public key missing curve parameter".to_string())?
                .decode_as()
                .map_err(|_| "EC public key curve parameter is not a valid OID".to_string())?;
            if curve_oid != OID_SECP384R1 {
                return Err("leaf certificate EC curve is not P-384 (secp384r1)".into());
            }
            let key_bytes = spki
                .subject_public_key
                .as_bytes()
                .ok_or_else(|| "leaf EC public key bitstring is malformed".to_string())?;
            let vk = P384VerifyingKey::from_sec1_bytes(key_bytes)
                .map_err(|_| "leaf P-384 public key is invalid".to_string())?;
            let sig = P384Signature::from_slice(signature)
                .map_err(|_| "COSE ES384 signature must be 96-byte raw r||s".to_string())?;
            vk.verify(sig_structure, &sig)
                .map_err(|_| "COSE_Sign1 ES384 signature verification failed".to_string())
        }
        COSE_ALG_EDDSA => {
            if spki.algorithm.oid != OID_ED25519 {
                return Err(
                    "leaf certificate public key is not Ed25519 (required for EdDSA)".into(),
                );
            }
            let key_bytes = spki
                .subject_public_key
                .as_bytes()
                .ok_or_else(|| "leaf Ed25519 public key bitstring is malformed".to_string())?;
            let key_arr: [u8; 32] = key_bytes
                .try_into()
                .map_err(|_| "leaf Ed25519 public key must be 32 bytes".to_string())?;
            let vk = Ed25519VerifyingKey::from_bytes(&key_arr)
                .map_err(|_| "leaf Ed25519 public key is invalid".to_string())?;
            let sig_arr: [u8; 64] = signature
                .try_into()
                .map_err(|_| "COSE EdDSA signature must be 64 bytes".to_string())?;
            let sig = Ed25519Signature::from_bytes(&sig_arr);
            vk.verify_strict(sig_structure, &sig)
                .map_err(|_| "COSE_Sign1 EdDSA signature verification failed".to_string())
        }
        COSE_ALG_PS256 => {
            use rsa::signature::Verifier as RsaVerifier;
            if spki.algorithm.oid != OID_RSA_ENCRYPTION && spki.algorithm.oid != OID_RSASSA_PSS {
                return Err("leaf certificate public key is not RSA (required for PS256)".into());
            }
            let key_bytes = spki
                .subject_public_key
                .as_bytes()
                .ok_or_else(|| "leaf RSA public key bitstring is malformed".to_string())?;
            let rsa_pub = RsaPublicKey::from_pkcs1_der(key_bytes)
                .map_err(|_| "leaf RSA public key is invalid PKCS#1 DER".to_string())?;
            let vk = rsa::pss::VerifyingKey::<Sha256>::new(rsa_pub);
            let sig = rsa::pss::Signature::try_from(signature)
                .map_err(|_| "COSE PS256 signature is malformed".to_string())?;
            vk.verify(sig_structure, &sig)
                .map_err(|_| "COSE_Sign1 PS256 signature verification failed".to_string())
        }
        _ => Err(format!("unsupported COSE algorithm {alg}")),
    }
}

fn verify_cert_signature(child: &Certificate, issuer: &Certificate) -> Result<(), String> {
    let tbs_der = child
        .tbs_certificate
        .to_der()
        .map_err(|_| "failed to encode child TBS certificate".to_string())?;
    let sig_bytes = child
        .signature
        .as_bytes()
        .ok_or_else(|| "certificate signature bitstring is malformed".to_string())?;
    let spki = issuer
        .tbs_certificate
        .subject_public_key_info
        .owned_to_ref();

    if child.signature_algorithm.oid == OID_ECDSA_WITH_SHA256 {
        if spki.algorithm.oid != OID_EC_PUBLIC_KEY {
            return Err("issuer SPKI is not EC for ecdsa-with-SHA256 certificate".into());
        }
        let key_bytes = spki
            .subject_public_key
            .as_bytes()
            .ok_or_else(|| "issuer EC public key is malformed".to_string())?;
        let vk = P256VerifyingKey::from_sec1_bytes(key_bytes)
            .map_err(|_| "issuer P-256 public key is invalid".to_string())?;
        let sig = P256Signature::from_der(sig_bytes)
            .map_err(|_| "certificate ECDSA DER signature is malformed".to_string())?;
        vk.verify(&tbs_der, &sig)
            .map_err(|_| "X.509 certificate ECDSA P-256 signature verification failed".to_string())
    } else if child.signature_algorithm.oid == OID_ECDSA_WITH_SHA384 {
        if spki.algorithm.oid != OID_EC_PUBLIC_KEY {
            return Err("issuer SPKI is not EC for ecdsa-with-SHA384 certificate".into());
        }
        let key_bytes = spki
            .subject_public_key
            .as_bytes()
            .ok_or_else(|| "issuer EC public key is malformed".to_string())?;
        let vk = P384VerifyingKey::from_sec1_bytes(key_bytes)
            .map_err(|_| "issuer P-384 public key is invalid".to_string())?;
        let sig = P384Signature::from_der(sig_bytes)
            .map_err(|_| "certificate ECDSA P-384 DER signature is malformed".to_string())?;
        vk.verify(&tbs_der, &sig)
            .map_err(|_| "X.509 certificate ECDSA P-384 signature verification failed".to_string())
    } else if child.signature_algorithm.oid == OID_ED25519 {
        if spki.algorithm.oid != OID_ED25519 {
            return Err("issuer SPKI is not Ed25519 for id-Ed25519 certificate".into());
        }
        let key_bytes = spki
            .subject_public_key
            .as_bytes()
            .ok_or_else(|| "issuer Ed25519 public key is malformed".to_string())?;
        let key_arr: [u8; 32] = key_bytes
            .try_into()
            .map_err(|_| "issuer Ed25519 public key must be 32 bytes".to_string())?;
        let vk = Ed25519VerifyingKey::from_bytes(&key_arr)
            .map_err(|_| "issuer Ed25519 public key is invalid".to_string())?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| "certificate Ed25519 signature must be 64 bytes".to_string())?;
        let sig = Ed25519Signature::from_bytes(&sig_arr);
        vk.verify_strict(&tbs_der, &sig)
            .map_err(|_| "X.509 certificate Ed25519 signature verification failed".to_string())
    } else if child.signature_algorithm.oid == OID_SHA256_WITH_RSA
        || child.signature_algorithm.oid == OID_SHA384_WITH_RSA
        || child.signature_algorithm.oid == OID_SHA512_WITH_RSA
        || child.signature_algorithm.oid == OID_RSASSA_PSS
    {
        use rsa::signature::Verifier as RsaVerifier;
        if spki.algorithm.oid != OID_RSA_ENCRYPTION && spki.algorithm.oid != OID_RSASSA_PSS {
            return Err("issuer SPKI is not RSA for RSA-signed certificate".into());
        }
        let key_bytes = spki
            .subject_public_key
            .as_bytes()
            .ok_or_else(|| "issuer RSA public key is malformed".to_string())?;
        let rsa_pub = RsaPublicKey::from_pkcs1_der(key_bytes)
            .map_err(|_| "issuer RSA public key is invalid PKCS#1 DER".to_string())?;
        if child.signature_algorithm.oid == OID_SHA256_WITH_RSA {
            let vk = rsa::pkcs1v15::VerifyingKey::<Sha256>::new(rsa_pub);
            let sig = rsa::pkcs1v15::Signature::try_from(sig_bytes)
                .map_err(|_| "certificate RSA-SHA256 signature is malformed".to_string())?;
            vk.verify(&tbs_der, &sig).map_err(|_| {
                "X.509 certificate RSA-SHA256 signature verification failed".to_string()
            })
        } else if child.signature_algorithm.oid == OID_SHA384_WITH_RSA {
            let vk = rsa::pkcs1v15::VerifyingKey::<Sha384>::new(rsa_pub);
            let sig = rsa::pkcs1v15::Signature::try_from(sig_bytes)
                .map_err(|_| "certificate RSA-SHA384 signature is malformed".to_string())?;
            vk.verify(&tbs_der, &sig).map_err(|_| {
                "X.509 certificate RSA-SHA384 signature verification failed".to_string()
            })
        } else if child.signature_algorithm.oid == OID_SHA512_WITH_RSA {
            let vk = rsa::pkcs1v15::VerifyingKey::<Sha512>::new(rsa_pub);
            let sig = rsa::pkcs1v15::Signature::try_from(sig_bytes)
                .map_err(|_| "certificate RSA-SHA512 signature is malformed".to_string())?;
            vk.verify(&tbs_der, &sig).map_err(|_| {
                "X.509 certificate RSA-SHA512 signature verification failed".to_string()
            })
        } else {
            let vk = rsa::pss::VerifyingKey::<Sha256>::new(rsa_pub);
            let sig = rsa::pss::Signature::try_from(sig_bytes)
                .map_err(|_| "certificate RSA-PSS signature is malformed".to_string())?;
            vk.verify(&tbs_der, &sig)
                .map_err(|_| "X.509 certificate RSA-PSS signature verification failed".to_string())
        }
    } else {
        Err(format!(
            "unsupported X.509 signature algorithm OID {}",
            child.signature_algorithm.oid
        ))
    }
}

fn check_validity(
    cert: &Certificate,
    evaluation_time_unix: u64,
    label: &str,
) -> Result<(), String> {
    let not_before = cert
        .tbs_certificate
        .validity
        .not_before
        .to_unix_duration()
        .as_secs();
    let not_after = cert
        .tbs_certificate
        .validity
        .not_after
        .to_unix_duration()
        .as_secs();
    if evaluation_time_unix < not_before {
        return Err(format!(
            "{label} certificate is not yet valid at evaluation_time_unix={evaluation_time_unix} (not_before={not_before})"
        ));
    }
    if evaluation_time_unix > not_after {
        return Err(format!(
            "{label} certificate expired at evaluation_time_unix={evaluation_time_unix} (not_after={not_after})"
        ));
    }
    Ok(())
}

fn get_basic_constraints(cert: &Certificate) -> Result<Option<BasicConstraints>, String> {
    let Some(exts) = &cert.tbs_certificate.extensions else {
        return Ok(None);
    };
    for ext in exts.iter() {
        if ext.extn_id == OID_BASIC_CONSTRAINTS {
            let bc = BasicConstraints::from_der(ext.extn_value.as_bytes())
                .map_err(|_| "malformed BasicConstraints extension".to_string())?;
            return Ok(Some(bc));
        }
    }
    Ok(None)
}

fn get_key_usage(cert: &Certificate) -> Result<Option<KeyUsage>, String> {
    let Some(exts) = &cert.tbs_certificate.extensions else {
        return Ok(None);
    };
    for ext in exts.iter() {
        if ext.extn_id == OID_KEY_USAGE {
            let ku = KeyUsage::from_der(ext.extn_value.as_bytes())
                .map_err(|_| "malformed KeyUsage extension".to_string())?;
            return Ok(Some(ku));
        }
    }
    Ok(None)
}

fn extract_common_name(name: &x509_cert::name::Name) -> Option<String> {
    for rdn in name.0.iter() {
        for atv in rdn.0.iter() {
            if atv.oid == OID_COMMON_NAME {
                if let Ok(s) = std::str::from_utf8(atv.value.value()) {
                    return Some(s.to_string());
                }
            }
        }
    }
    None
}

#[derive(Debug, Clone)]
pub struct AnchorCert {
    pub anchor_id: String,
    pub issuer_label: String,
    pub status: String,
    pub cert: Certificate,
}

#[derive(Debug, Clone)]
pub struct CoseX509Outcome {
    pub status: String,
    pub signature_verified: bool,
    pub trust_root_status: String,
    pub c2pa_standard_validation: String,
    pub provenance_verification: String,
    pub signer_subject: Option<String>,
    pub signer_issuer: Option<String>,
    pub findings: Vec<String>,
}

pub fn verify_cose_and_x509(
    cose: &ParsedCoseSign1,
    canonical_claim: &[u8],
    anchors: &[AnchorCert],
    evaluation_time_unix: u64,
) -> Result<CoseX509Outcome, VerifyError> {
    let Some(alg_label) = alg_name(cose.alg) else {
        return Ok(CoseX509Outcome {
            status: "SIGNATURE_UNSUPPORTED".into(),
            signature_verified: false,
            trust_root_status: "NOT_EVALUATED".into(),
            c2pa_standard_validation: "UNSUPPORTED".into(),
            provenance_verification: "NOT_PERFORMED".into(),
            signer_subject: None,
            signer_issuer: None,
            findings: vec![format!(
                "COSE algorithm {} is not supported (supported: ES256/-7, ES384/-35, EdDSA/-8, PS256/-37)",
                cose.alg
            )],
        });
    };

    // Parse certificates in x5chain
    let mut chain = Vec::with_capacity(cose.x5chain_der.len());
    for (idx, der_bytes) in cose.x5chain_der.iter().enumerate() {
        let cert = Certificate::from_der(der_bytes).map_err(|_| {
            VerifyError::InvalidInput(format!("x5chain certificate {idx} is malformed DER"))
        })?;
        chain.push(cert);
    }

    let leaf = &chain[0];
    let leaf_subject = extract_common_name(&leaf.tbs_certificate.subject)
        .unwrap_or_else(|| leaf.tbs_certificate.subject.to_string());
    let leaf_issuer = extract_common_name(&leaf.tbs_certificate.issuer)
        .unwrap_or_else(|| leaf.tbs_certificate.issuer.to_string());

    // Verify embedded payload matches canonical claim if present
    if let Some(embedded) = &cose.payload {
        if embedded.as_slice() != canonical_claim {
            return Ok(CoseX509Outcome {
                status: "SIGNATURE_INVALID".into(),
                signature_verified: false,
                trust_root_status: "NOT_EVALUATED".into(),
                c2pa_standard_validation: "FAILED".into(),
                provenance_verification: "FAILED".into(),
                signer_subject: Some(leaf_subject),
                signer_issuer: Some(leaf_issuer),
                findings: vec![
                    "COSE_Sign1 embedded payload does not match canonical C2PA claim".into(),
                ],
            });
        }
    }

    // 1. Validate leaf certificate constraints & validity
    if let Err(reason) = check_validity(leaf, evaluation_time_unix, "leaf") {
        return Ok(CoseX509Outcome {
            status: "CERTIFICATE_INVALID".into(),
            signature_verified: false,
            trust_root_status: "NOT_EVALUATED".into(),
            c2pa_standard_validation: "FAILED".into(),
            provenance_verification: "FAILED".into(),
            signer_subject: Some(leaf_subject),
            signer_issuer: Some(leaf_issuer),
            findings: vec![reason],
        });
    }
    match get_basic_constraints(leaf) {
        Ok(Some(bc)) if bc.ca => {
            return Ok(CoseX509Outcome {
                status: "CERTIFICATE_INVALID".into(),
                signature_verified: false,
                trust_root_status: "NOT_EVALUATED".into(),
                c2pa_standard_validation: "FAILED".into(),
                provenance_verification: "FAILED".into(),
                signer_subject: Some(leaf_subject),
                signer_issuer: Some(leaf_issuer),
                findings: vec!["leaf certificate must not have BasicConstraints CA=true".into()],
            });
        }
        Err(reason) => {
            return Ok(CoseX509Outcome {
                status: "CERTIFICATE_INVALID".into(),
                signature_verified: false,
                trust_root_status: "NOT_EVALUATED".into(),
                c2pa_standard_validation: "FAILED".into(),
                provenance_verification: "FAILED".into(),
                signer_subject: Some(leaf_subject),
                signer_issuer: Some(leaf_issuer),
                findings: vec![reason],
            });
        }
        _ => {}
    }
    match get_key_usage(leaf) {
        Ok(Some(ku)) if !ku.0.contains(KeyUsages::DigitalSignature) => {
            return Ok(CoseX509Outcome {
                status: "CERTIFICATE_INVALID".into(),
                signature_verified: false,
                trust_root_status: "NOT_EVALUATED".into(),
                c2pa_standard_validation: "FAILED".into(),
                provenance_verification: "FAILED".into(),
                signer_subject: Some(leaf_subject),
                signer_issuer: Some(leaf_issuer),
                findings: vec!["leaf certificate KeyUsage lacks digitalSignature".into()],
            });
        }
        Err(reason) => {
            return Ok(CoseX509Outcome {
                status: "CERTIFICATE_INVALID".into(),
                signature_verified: false,
                trust_root_status: "NOT_EVALUATED".into(),
                c2pa_standard_validation: "FAILED".into(),
                provenance_verification: "FAILED".into(),
                signer_subject: Some(leaf_subject),
                signer_issuer: Some(leaf_issuer),
                findings: vec![reason],
            });
        }
        _ => {}
    }

    // 2. Validate intermediate links inside x5chain
    for i in 0..chain.len().saturating_sub(1) {
        let child = &chain[i];
        let parent = &chain[i + 1];
        if child.tbs_certificate.issuer != parent.tbs_certificate.subject {
            return Ok(CoseX509Outcome {
                status: "CERTIFICATE_INVALID".into(),
                signature_verified: false,
                trust_root_status: "NOT_EVALUATED".into(),
                c2pa_standard_validation: "FAILED".into(),
                provenance_verification: "FAILED".into(),
                signer_subject: Some(leaf_subject),
                signer_issuer: Some(leaf_issuer),
                findings: vec![format!(
                    "x5chain issuer/subject mismatch between certificate {i} and {}",
                    i + 1
                )],
            });
        }
        if let Err(reason) = check_validity(parent, evaluation_time_unix, "intermediate CA") {
            return Ok(CoseX509Outcome {
                status: "CERTIFICATE_INVALID".into(),
                signature_verified: false,
                trust_root_status: "NOT_EVALUATED".into(),
                c2pa_standard_validation: "FAILED".into(),
                provenance_verification: "FAILED".into(),
                signer_subject: Some(leaf_subject),
                signer_issuer: Some(leaf_issuer),
                findings: vec![reason],
            });
        }
        match get_basic_constraints(parent) {
            Ok(Some(bc)) if bc.ca => {
                if let Some(max_len) = bc.path_len_constraint {
                    if i > max_len as usize {
                        return Ok(CoseX509Outcome {
                            status: "CERTIFICATE_INVALID".into(),
                            signature_verified: false,
                            trust_root_status: "NOT_EVALUATED".into(),
                            c2pa_standard_validation: "FAILED".into(),
                            provenance_verification: "FAILED".into(),
                            signer_subject: Some(leaf_subject),
                            signer_issuer: Some(leaf_issuer),
                            findings: vec!["intermediate CA pathLenConstraint exceeded".into()],
                        });
                    }
                }
            }
            _ => {
                return Ok(CoseX509Outcome {
                    status: "CERTIFICATE_INVALID".into(),
                    signature_verified: false,
                    trust_root_status: "NOT_EVALUATED".into(),
                    c2pa_standard_validation: "FAILED".into(),
                    provenance_verification: "FAILED".into(),
                    signer_subject: Some(leaf_subject),
                    signer_issuer: Some(leaf_issuer),
                    findings: vec!["intermediate certificate lacks BasicConstraints CA=true".into()],
                });
            }
        }
        if let Ok(Some(ku)) = get_key_usage(parent) {
            if !ku.0.contains(KeyUsages::KeyCertSign) {
                return Ok(CoseX509Outcome {
                    status: "CERTIFICATE_INVALID".into(),
                    signature_verified: false,
                    trust_root_status: "NOT_EVALUATED".into(),
                    c2pa_standard_validation: "FAILED".into(),
                    provenance_verification: "FAILED".into(),
                    signer_subject: Some(leaf_subject),
                    signer_issuer: Some(leaf_issuer),
                    findings: vec!["intermediate CA KeyUsage lacks keyCertSign".into()],
                });
            }
        }
        if let Err(reason) = verify_cert_signature(child, parent) {
            return Ok(CoseX509Outcome {
                status: "CERTIFICATE_INVALID".into(),
                signature_verified: false,
                trust_root_status: "NOT_EVALUATED".into(),
                c2pa_standard_validation: "FAILED".into(),
                provenance_verification: "FAILED".into(),
                signer_subject: Some(leaf_subject),
                signer_issuer: Some(leaf_issuer),
                findings: vec![reason],
            });
        }
    }

    // 3. Anchor top of chain against caller-supplied trust anchors
    let top = chain.last().expect("chain is non-empty");
    let mut matched_anchor: Option<&AnchorCert> = None;
    let mut anchor_error: Option<String> = None;
    for anchor in anchors {
        if top.tbs_certificate.issuer != anchor.cert.tbs_certificate.subject {
            continue;
        }
        if verify_cert_signature(top, &anchor.cert).is_ok() {
            matched_anchor = Some(anchor);
            break;
        } else {
            anchor_error = Some(format!(
                "certificate chain signature did not verify under anchor {}",
                anchor.anchor_id
            ));
        }
    }

    let Some(anchor) = matched_anchor else {
        let mut findings =
            vec!["certificate chain does not chain to any supplied trust anchor".into()];
        if let Some(err) = anchor_error {
            findings.push(err);
        }
        return Ok(CoseX509Outcome {
            status: "TRUST_ROOT_REJECTED".into(),
            signature_verified: false,
            trust_root_status: "MISSING".into(),
            c2pa_standard_validation: "FAILED".into(),
            provenance_verification: "FAILED".into(),
            signer_subject: Some(leaf_subject),
            signer_issuer: Some(leaf_issuer),
            findings,
        });
    };

    if anchor.status != "active" {
        return Ok(CoseX509Outcome {
            status: "TRUST_ROOT_REJECTED".into(),
            signature_verified: false,
            trust_root_status: "REVOKED".into(),
            c2pa_standard_validation: "FAILED".into(),
            provenance_verification: "FAILED".into(),
            signer_subject: Some(leaf_subject),
            signer_issuer: Some(leaf_issuer),
            findings: vec![format!(
                "trust anchor {} status is {}",
                anchor.anchor_id, anchor.status
            )],
        });
    }

    if let Err(reason) = check_validity(&anchor.cert, evaluation_time_unix, "trust anchor") {
        return Ok(CoseX509Outcome {
            status: "CERTIFICATE_INVALID".into(),
            signature_verified: false,
            trust_root_status: "EXPIRED".into(),
            c2pa_standard_validation: "FAILED".into(),
            provenance_verification: "FAILED".into(),
            signer_subject: Some(leaf_subject),
            signer_issuer: Some(leaf_issuer),
            findings: vec![reason],
        });
    }

    match get_basic_constraints(&anchor.cert) {
        Ok(Some(bc)) if bc.ca => {}
        _ => {
            return Ok(CoseX509Outcome {
                status: "TRUST_ROOT_REJECTED".into(),
                signature_verified: false,
                trust_root_status: "INVALID".into(),
                c2pa_standard_validation: "FAILED".into(),
                provenance_verification: "FAILED".into(),
                signer_subject: Some(leaf_subject),
                signer_issuer: Some(leaf_issuer),
                findings: vec!["trust anchor certificate lacks BasicConstraints CA=true".into()],
            });
        }
    }

    // 4. Verify COSE_Sign1 cryptographic signature over Sig_structure using leaf SPKI
    let sig_structure = cose_sig_structure(&cose.protected_raw, canonical_claim);
    let leaf_spki = leaf.tbs_certificate.subject_public_key_info.owned_to_ref();
    if let Err(reason) =
        verify_cose_sig_with_spki(cose.alg, leaf_spki, &sig_structure, &cose.signature)
    {
        return Ok(CoseX509Outcome {
            status: "SIGNATURE_INVALID".into(),
            signature_verified: false,
            trust_root_status: "ACTIVE".into(),
            c2pa_standard_validation: "FAILED".into(),
            provenance_verification: "FAILED".into(),
            signer_subject: Some(leaf_subject),
            signer_issuer: Some(leaf_issuer),
            findings: vec![reason],
        });
    }

    Ok(CoseX509Outcome {
        status: "SIGNATURE_VALID".into(),
        signature_verified: true,
        trust_root_status: "ACTIVE".into(),
        c2pa_standard_validation: "COSE_SIGN1_X509_VERIFIED".into(),
        provenance_verification: "OFFLINE_X509_CHAIN_VERIFIED".into(),
        signer_subject: Some(leaf_subject),
        signer_issuer: Some(leaf_issuer),
        findings: vec![
            format!(
                "COSE_Sign1 ({alg_label}) signature verified over RFC 9052 Sig_structure"
            ),
            format!(
                "X.509 certificate chain ({} cert(s)) verified offline against active trust anchor {} ({})",
                chain.len(),
                anchor.anchor_id,
                anchor.issuer_label
            ),
            "offline verification grants no execution authority; revocation freshness remains a host obligation".into(),
        ],
    })
}

/// Deterministic helper to build a tagged RFC 9052 COSE_Sign1 structure with detached payload
/// and protected `alg` (1) and `x5chain` (33) headers.
pub fn encode_cose_sign1(alg: i64, x5chain_der: &[Vec<u8>], signature: &[u8]) -> Vec<u8> {
    let x5chain_val = if x5chain_der.len() == 1 {
        CborValue::Bytes(x5chain_der[0].clone())
    } else {
        CborValue::Array(
            x5chain_der
                .iter()
                .map(|c| CborValue::Bytes(c.clone()))
                .collect(),
        )
    };
    let protected_raw = encode_cbor(&CborValue::Map(vec![
        (
            CborValue::Unsigned(COSE_HEADER_ALG as u64),
            CborValue::Negative(alg),
        ),
        (CborValue::Unsigned(COSE_HEADER_X5CHAIN as u64), x5chain_val),
    ]));
    encode_cbor(&CborValue::Tag(
        COSE_TAG_SIGN1,
        Box::new(CborValue::Array(vec![
            CborValue::Bytes(protected_raw),
            CborValue::Map(Vec::new()),
            CborValue::Null,
            CborValue::Bytes(signature.to_vec()),
        ])),
    ))
}

/// Build the protected header bytes for a COSE_Sign1 with the given alg and x5chain.
pub fn encode_cose_protected_header(alg: i64, x5chain_der: &[Vec<u8>]) -> Vec<u8> {
    let x5chain_val = if x5chain_der.len() == 1 {
        CborValue::Bytes(x5chain_der[0].clone())
    } else {
        CborValue::Array(
            x5chain_der
                .iter()
                .map(|c| CborValue::Bytes(c.clone()))
                .collect(),
        )
    };
    encode_cbor(&CborValue::Map(vec![
        (
            CborValue::Unsigned(COSE_HEADER_ALG as u64),
            CborValue::Negative(alg),
        ),
        (CborValue::Unsigned(COSE_HEADER_X5CHAIN as u64), x5chain_val),
    ]))
}

/// Build an RFC 5280 DER-encoded X.509 v3 certificate signed with P-256 (ecdsa-with-SHA256).
#[allow(clippy::too_many_arguments)]
pub fn build_p256_cert_der(
    serial: u8,
    subject_cn: &str,
    issuer_cn: &str,
    not_before_unix: u64,
    not_after_unix: u64,
    subject_verifying_key: &P256VerifyingKey,
    issuer_signing_key: &p256::ecdsa::SigningKey,
    is_ca: bool,
) -> Result<Vec<u8>, VerifyError> {
    use der::asn1::OctetString;
    use der::{Any, DateTime};
    use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
    use std::str::FromStr;
    use x509_cert::{
        ext::Extension,
        name::Name,
        serial_number::SerialNumber,
        time::{Time, Validity},
        TbsCertificate, Version,
    };

    let subject = Name::from_str(&format!("CN={subject_cn}"))
        .map_err(|_| VerifyError::InvalidInput("invalid subject CN".into()))?;
    let issuer = Name::from_str(&format!("CN={issuer_cn}"))
        .map_err(|_| VerifyError::InvalidInput("invalid issuer CN".into()))?;

    let nb = DateTime::from_unix_duration(core::time::Duration::from_secs(not_before_unix))
        .map_err(|_| VerifyError::InvalidInput("invalid not_before".into()))?;
    let na = DateTime::from_unix_duration(core::time::Duration::from_secs(not_after_unix))
        .map_err(|_| VerifyError::InvalidInput("invalid not_after".into()))?;

    let validity = Validity {
        not_before: Time::GeneralTime(der::asn1::GeneralizedTime::from_date_time(nb)),
        not_after: Time::GeneralTime(der::asn1::GeneralizedTime::from_date_time(na)),
    };

    let curve_any = Any::encode_from(&OID_SECP256R1)
        .map_err(|_| VerifyError::InvalidInput("failed to encode curve OID".into()))?;
    let spki = SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: OID_EC_PUBLIC_KEY,
            parameters: Some(curve_any),
        },
        subject_public_key: BitString::from_bytes(
            subject_verifying_key.to_sec1_point(false).as_bytes(),
        )
        .map_err(|_| VerifyError::InvalidInput("failed to encode P-256 SPKI".into()))?,
    };

    let bc_der = BasicConstraints {
        ca: is_ca,
        path_len_constraint: None,
    }
    .to_der()
    .map_err(|_| VerifyError::InvalidInput("failed to encode BasicConstraints".into()))?;
    let ku_flags = if is_ca {
        KeyUsages::KeyCertSign | KeyUsages::CRLSign
    } else {
        KeyUsages::DigitalSignature.into()
    };
    let ku_der = KeyUsage(ku_flags)
        .to_der()
        .map_err(|_| VerifyError::InvalidInput("failed to encode KeyUsage".into()))?;

    let extensions = vec![
        Extension {
            extn_id: OID_BASIC_CONSTRAINTS,
            critical: true,
            extn_value: OctetString::new(bc_der)
                .map_err(|_| VerifyError::InvalidInput("octet string error".into()))?,
        },
        Extension {
            extn_id: OID_KEY_USAGE,
            critical: true,
            extn_value: OctetString::new(ku_der)
                .map_err(|_| VerifyError::InvalidInput("octet string error".into()))?,
        },
    ];

    let sig_alg = AlgorithmIdentifierOwned {
        oid: OID_ECDSA_WITH_SHA256,
        parameters: None,
    };

    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::from(serial),
        signature: sig_alg.clone(),
        issuer,
        validity,
        subject,
        subject_public_key_info: spki,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(extensions),
    };

    let tbs_der = tbs
        .to_der()
        .map_err(|_| VerifyError::InvalidInput("failed to encode TBS".into()))?;
    use p256::ecdsa::signature::Signer as _;
    let sig: P256Signature = issuer_signing_key.sign(&tbs_der);
    let sig_der = sig.to_der();

    let cert = Certificate {
        tbs_certificate: tbs,
        signature_algorithm: sig_alg,
        signature: BitString::from_bytes(sig_der.as_bytes())
            .map_err(|_| VerifyError::InvalidInput("failed to encode cert sig".into()))?,
    };
    cert.to_der()
        .map_err(|_| VerifyError::InvalidInput("failed to encode X.509 cert".into()))
}

/// Build an RFC 5280 DER-encoded X.509 v3 certificate signed with Ed25519 (id-Ed25519).
#[allow(clippy::too_many_arguments)]
pub fn build_ed25519_cert_der(
    serial: u8,
    subject_cn: &str,
    issuer_cn: &str,
    not_before_unix: u64,
    not_after_unix: u64,
    subject_verifying_key: &Ed25519VerifyingKey,
    issuer_signing_key: &ed25519_dalek::SigningKey,
    is_ca: bool,
) -> Result<Vec<u8>, VerifyError> {
    use der::asn1::OctetString;
    use der::DateTime;
    use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
    use std::str::FromStr;
    use x509_cert::{
        ext::Extension,
        name::Name,
        serial_number::SerialNumber,
        time::{Time, Validity},
        TbsCertificate, Version,
    };

    let subject = Name::from_str(&format!("CN={subject_cn}"))
        .map_err(|_| VerifyError::InvalidInput("invalid subject CN".into()))?;
    let issuer = Name::from_str(&format!("CN={issuer_cn}"))
        .map_err(|_| VerifyError::InvalidInput("invalid issuer CN".into()))?;

    let nb = DateTime::from_unix_duration(core::time::Duration::from_secs(not_before_unix))
        .map_err(|_| VerifyError::InvalidInput("invalid not_before".into()))?;
    let na = DateTime::from_unix_duration(core::time::Duration::from_secs(not_after_unix))
        .map_err(|_| VerifyError::InvalidInput("invalid not_after".into()))?;

    let validity = Validity {
        not_before: Time::GeneralTime(der::asn1::GeneralizedTime::from_date_time(nb)),
        not_after: Time::GeneralTime(der::asn1::GeneralizedTime::from_date_time(na)),
    };

    let spki = SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: OID_ED25519,
            parameters: None,
        },
        subject_public_key: BitString::from_bytes(subject_verifying_key.as_bytes())
            .map_err(|_| VerifyError::InvalidInput("failed to encode Ed25519 SPKI".into()))?,
    };

    let bc_der = BasicConstraints {
        ca: is_ca,
        path_len_constraint: None,
    }
    .to_der()
    .map_err(|_| VerifyError::InvalidInput("failed to encode BasicConstraints".into()))?;
    let ku_flags = if is_ca {
        KeyUsages::KeyCertSign | KeyUsages::CRLSign
    } else {
        KeyUsages::DigitalSignature.into()
    };
    let ku_der = KeyUsage(ku_flags)
        .to_der()
        .map_err(|_| VerifyError::InvalidInput("failed to encode KeyUsage".into()))?;

    let extensions = vec![
        Extension {
            extn_id: OID_BASIC_CONSTRAINTS,
            critical: true,
            extn_value: OctetString::new(bc_der)
                .map_err(|_| VerifyError::InvalidInput("octet string error".into()))?,
        },
        Extension {
            extn_id: OID_KEY_USAGE,
            critical: true,
            extn_value: OctetString::new(ku_der)
                .map_err(|_| VerifyError::InvalidInput("octet string error".into()))?,
        },
    ];

    let sig_alg = AlgorithmIdentifierOwned {
        oid: OID_ED25519,
        parameters: None,
    };

    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::from(serial),
        signature: sig_alg.clone(),
        issuer,
        validity,
        subject,
        subject_public_key_info: spki,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(extensions),
    };

    let tbs_der = tbs
        .to_der()
        .map_err(|_| VerifyError::InvalidInput("failed to encode TBS".into()))?;
    use ed25519_dalek::Signer as _;
    let sig = issuer_signing_key.sign(&tbs_der);

    let cert = Certificate {
        tbs_certificate: tbs,
        signature_algorithm: sig_alg,
        signature: BitString::from_bytes(&sig.to_bytes())
            .map_err(|_| VerifyError::InvalidInput("failed to encode cert sig".into()))?,
    };
    cert.to_der()
        .map_err(|_| VerifyError::InvalidInput("failed to encode X.509 cert".into()))
}

/// Parse one or more PEM-encoded X.509 certificates into active `AnchorCert` entries.
pub fn parse_pem_trust_anchors(pem: &str) -> Result<Vec<AnchorCert>, VerifyError> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";

    let mut anchors = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find(BEGIN) {
        let after_start = &rest[start..];
        let Some(end_rel) = after_start.find(END) else {
            return Err(VerifyError::InvalidInput(
                "unterminated PEM CERTIFICATE block".into(),
            ));
        };
        let block = &after_start[..end_rel + END.len()];
        let (label, der_bytes) = der::pem::decode_vec(block.as_bytes()).map_err(|_| {
            VerifyError::InvalidInput("failed to decode PEM certificate block".into())
        })?;
        if label != "CERTIFICATE" {
            return Err(VerifyError::InvalidInput(
                "unexpected PEM label in trust anchors".into(),
            ));
        }
        if der_bytes.is_empty() || der_bytes.len() > MAX_CERT_DER_BYTES {
            return Err(VerifyError::InvalidInput(
                "trust anchor certificate DER is empty or exceeds size limit".into(),
            ));
        }
        if anchors.len() >= MAX_TRUST_ANCHORS {
            return Err(VerifyError::InvalidInput(
                "trust anchors exceed maximum count of 64".into(),
            ));
        }
        let cert = Certificate::from_der(&der_bytes).map_err(|_| {
            VerifyError::InvalidInput("trust anchor certificate is malformed DER".into())
        })?;
        let issuer_label = extract_common_name(&cert.tbs_certificate.subject)
            .unwrap_or_else(|| cert.tbs_certificate.subject.to_string());
        anchors.push(AnchorCert {
            anchor_id: format!("pem-anchor-{}", anchors.len() + 1),
            issuer_label,
            status: "active".into(),
            cert,
        });
        rest = &after_start[end_rel + END.len()..];
    }

    if anchors.is_empty() {
        return Err(VerifyError::InvalidInput(
            "trust_anchors_pem contains no PEM CERTIFICATE blocks".into(),
        ));
    }
    Ok(anchors)
}

// Keep Tag import used only if needed; remove warning if unused
#[allow(dead_code)]
fn _assert_tag_available() -> Tag {
    Tag::Sequence
}
