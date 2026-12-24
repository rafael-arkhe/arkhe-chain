//! Codec CBOR determinístico e permissivo para estruturas C2PA/COSE offline.

use super::cose::{MAX_ASSET_CBOR_BYTES, MAX_COSE_BYTES};
use crate::error::VerifyError;

const MAX_CBOR_DEPTH: usize = 16;
const MAX_CBOR_ITEMS: usize = 256;
const MAX_ASSET_CBOR_ITEMS: usize = 4096;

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

/// Decodificador CBOR permissivo para caixas JUMBF C2PA embutidas (suporta contêineres
/// de comprimento indefinido e padding opcional com zeros à direita usado em caixas de assinatura C2PA).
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
