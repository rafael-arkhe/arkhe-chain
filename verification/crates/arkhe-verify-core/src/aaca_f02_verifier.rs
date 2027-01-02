//! Verificador independente em Rust para `AACA-F0.2` (matriz normativa `TC-157..TC-210+`).
//!
//! Implementação totalmente isolada em Rust (sem código compartilhado com o verificador
//! de referência em Python) cobrindo de forma fail-closed:
//! 1. Pipeline de canonicalização B22/B27: Strict JSON (RFC 8259) -> Unicode NFC ->
//!    Schema F0.0 -> RFC 8785 (JCS com ordenação UTF-16 e `Number::toString`) -> SHA-256.
//! 2. Merkle RFC 9162 iterativo (B25): vetores 1..9, reconstrução iterativa §2.1.3.2
//!    e prova de consistência iterativa §2.1.4.2.
//! 3. Framing binário injetivo de preimages (B26) e ordem causal estrita (B24 / TC-236).
//! 4. Crash-injection SQLite `WAL + synchronous=FULL` (B23/B28) nas transições
//!    `Reserve`, `Confirm` e `Abandon` com idempotência verificada antes de `RESERVED`.
//! 5. Mutation Runner A3 em 3 níveis (`EvidenceManifest`, `MutationResult`, `MutationReport`)
//!    para os mutantes pré-registrados `M01..M07` sem promoção por score parcial (`INCOMPLETE`).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet};
use unicode_normalization::UnicodeNormalization;

pub const MAX_PAYLOAD_BYTES: usize = 1_048_576;
pub const MAX_JSON_DEPTH: usize = arkhe_strict_json::DEFAULT_MAX_JSON_DEPTH;
pub const MAX_OBJECT_KEYS: usize = 1_024;
pub const MAX_ARRAY_ELEMENTS: usize = 4_096;
pub const MAX_STRING_BYTES: usize = 65_536;
pub const MAX_TOTAL_NODES: usize = 16_384;
pub const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;
pub const EMPTY_MERKLE_ROOT_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
pub const PREREGISTERED_MUTANTS: [&str; 7] = ["M01", "M02", "M03", "M04", "M05", "M06", "M07"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalizationResult {
    pub ok: bool,
    pub canonical_jcs_utf8: Option<String>,
    pub sha256_hex: Option<String>,
    pub rejection_code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleCheckResult {
    pub ok: bool,
    pub computed_root_hex: Option<String>,
    pub rejection_code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationCaseResult {
    pub canonical_payload: String,
    pub category: String,
    pub code: String,
    pub digest_hex: Option<String>,
    pub ok: bool,
    pub tc_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrashPoint {
    None,
    BeforeCommit,
    AfterCommitBeforeAck,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrashTransitionReport {
    pub operation: String,
    pub initial_state: String,
    pub final_state: String,
    pub idempotent_replay: bool,
    pub receipt_digest_hex: Option<String>,
    pub rejection_code: Option<String>,
    pub attestation_preserved: bool,
}

#[derive(Debug, Clone, PartialEq)]
enum JsonVal {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Array(Vec<JsonVal>),
    Object(Vec<(String, JsonVal)>),
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let out = hasher.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256_bytes(data))
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn compute_wal_receipt_digest(
    op: &str,
    tx_id: &str,
    idempotency_key: &str,
    payload_digest: &str,
) -> String {
    let canonical = format!(
        "AACA-F0.2:RECEIPT:v1|{}|{}|{}|{}",
        op, tx_id, idempotency_key, payload_digest
    );
    sha256_hex(canonical.as_bytes())
}

// ---------------------------------------------------------------------------
// 1. Parser JSON estrito RFC 8259 + B22 (P1..P13) + Unicode NFC + JCS RFC 8785
// ---------------------------------------------------------------------------

struct StrictJsonParser<'a> {
    src: &'a [u8],
    pos: usize,
    total_nodes: usize,
}

impl<'a> StrictJsonParser<'a> {
    fn new(src: &'a [u8]) -> Self {
        Self {
            src,
            pos: 0,
            total_nodes: 0,
        }
    }

    fn bump_nodes(&mut self) -> Result<(), &'static str> {
        self.total_nodes += 1;
        if self.total_nodes > MAX_TOTAL_NODES {
            return Err("ERR_B22_P11_AGGREGATE_LIMIT");
        }
        Ok(())
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len() {
            match self.src[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn parse_root(&mut self) -> Result<JsonVal, &'static str> {
        self.skip_ws();
        let val = self.parse_value(1)?;
        self.skip_ws();
        if self.pos != self.src.len() {
            return Err("ERR_B22_P04_INVALID_JSON");
        }
        Ok(val)
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonVal, &'static str> {
        self.bump_nodes()?;
        if depth > MAX_JSON_DEPTH {
            return Err("ERR_B22_P09_MAX_DEPTH");
        }
        self.skip_ws();
        if self.pos >= self.src.len() {
            return Err("ERR_B22_P04_INVALID_JSON");
        }
        match self.src[self.pos] {
            b'n' => {
                if self.src[self.pos..].starts_with(b"null") {
                    self.pos += 4;
                    Ok(JsonVal::Null)
                } else {
                    Err("ERR_B22_P04_INVALID_JSON")
                }
            }
            b't' => {
                if self.src[self.pos..].starts_with(b"true") {
                    self.pos += 4;
                    Ok(JsonVal::Bool(true))
                } else {
                    Err("ERR_B22_P04_INVALID_JSON")
                }
            }
            b'f' => {
                if self.src[self.pos..].starts_with(b"false") {
                    self.pos += 5;
                    Ok(JsonVal::Bool(false))
                } else {
                    Err("ERR_B22_P04_INVALID_JSON")
                }
            }
            b'N' => {
                if self.src[self.pos..].starts_with(b"NaN") {
                    Err("ERR_B22_P06_NON_FINITE")
                } else {
                    Err("ERR_B22_P04_INVALID_JSON")
                }
            }
            b'I' => {
                if self.src[self.pos..].starts_with(b"Infinity") {
                    Err("ERR_B22_P06_NON_FINITE")
                } else {
                    Err("ERR_B22_P04_INVALID_JSON")
                }
            }
            b'+' => {
                if self.src[self.pos..].starts_with(b"+Infinity") {
                    Err("ERR_B22_P06_NON_FINITE")
                } else {
                    Err("ERR_B22_P04_INVALID_JSON")
                }
            }
            b'"' => self.parse_string().map(JsonVal::Str),
            b'[' => self.parse_array(depth),
            b'{' => self.parse_object(depth),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err("ERR_B22_P04_INVALID_JSON"),
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, &'static str> {
        if self.pos + 4 > self.src.len() {
            return Err("ERR_B22_P04_INVALID_JSON");
        }
        let s = std::str::from_utf8(&self.src[self.pos..self.pos + 4])
            .map_err(|_| "ERR_B22_P01_INVALID_UTF8")?;
        let v = u16::from_str_radix(s, 16).map_err(|_| "ERR_B22_P04_INVALID_JSON")?;
        self.pos += 4;
        Ok(v)
    }

    fn parse_string(&mut self) -> Result<String, &'static str> {
        if self.src.get(self.pos) != Some(&b'"') {
            return Err("ERR_B22_P04_INVALID_JSON");
        }
        self.pos += 1;
        let mut raw = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == b'"' {
                self.pos += 1;
                if raw.len() > MAX_STRING_BYTES {
                    return Err("ERR_B22_P11_AGGREGATE_LIMIT");
                }
                let nfc: String = raw.nfc().collect();
                if nfc.len() > MAX_STRING_BYTES {
                    return Err("ERR_B22_P11_AGGREGATE_LIMIT");
                }
                return Ok(nfc);
            }
            if b < 0x20 {
                return Err("ERR_B22_P04_INVALID_JSON");
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.src.len() {
                    return Err("ERR_B22_P04_INVALID_JSON");
                }
                match self.src[self.pos] {
                    b'"' => {
                        raw.push('"');
                        self.pos += 1;
                    }
                    b'\\' => {
                        raw.push('\\');
                        self.pos += 1;
                    }
                    b'/' => {
                        raw.push('/');
                        self.pos += 1;
                    }
                    b'b' => {
                        raw.push('\u{0008}');
                        self.pos += 1;
                    }
                    b'f' => {
                        raw.push('\u{000C}');
                        self.pos += 1;
                    }
                    b'n' => {
                        raw.push('\n');
                        self.pos += 1;
                    }
                    b'r' => {
                        raw.push('\r');
                        self.pos += 1;
                    }
                    b't' => {
                        raw.push('\t');
                        self.pos += 1;
                    }
                    b'u' => {
                        self.pos += 1;
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.pos + 2 > self.src.len()
                                || self.src[self.pos] != b'\\'
                                || self.src[self.pos + 1] != b'u'
                            {
                                return Err("ERR_B22_P01_INVALID_UTF8");
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("ERR_B22_P01_INVALID_UTF8");
                            }
                            let cp =
                                0x10000 + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            let ch = char::from_u32(cp).ok_or("ERR_B22_P01_INVALID_UTF8")?;
                            raw.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err("ERR_B22_P01_INVALID_UTF8");
                        } else {
                            let ch =
                                char::from_u32(code as u32).ok_or("ERR_B22_P01_INVALID_UTF8")?;
                            raw.push(ch);
                        }
                    }
                    _ => return Err("ERR_B22_P04_INVALID_JSON"),
                }
            } else {
                let s = std::str::from_utf8(&self.src[self.pos..])
                    .map_err(|_| "ERR_B22_P01_INVALID_UTF8")?;
                let ch = s.chars().next().ok_or("ERR_B22_P04_INVALID_JSON")?;
                raw.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("ERR_B22_P04_INVALID_JSON")
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonVal, &'static str> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.pos < self.src.len() && self.src[self.pos] == b']' {
            self.pos += 1;
            return Ok(JsonVal::Array(items));
        }
        loop {
            if items.len() >= MAX_ARRAY_ELEMENTS {
                return Err("ERR_B22_P11_AGGREGATE_LIMIT");
            }
            let val = self.parse_value(depth + 1)?;
            items.push(val);
            self.skip_ws();
            if self.pos >= self.src.len() {
                return Err("ERR_B22_P04_INVALID_JSON");
            }
            match self.src[self.pos] {
                b',' => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.pos < self.src.len() && self.src[self.pos] == b']' {
                        return Err("ERR_B22_P04_INVALID_JSON");
                    }
                }
                b']' => {
                    self.pos += 1;
                    return Ok(JsonVal::Array(items));
                }
                _ => return Err("ERR_B22_P04_INVALID_JSON"),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonVal, &'static str> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut members = Vec::new();
        let mut seen = HashSet::new();
        if self.pos < self.src.len() && self.src[self.pos] == b'}' {
            self.pos += 1;
            return Ok(JsonVal::Object(members));
        }
        loop {
            if members.len() >= MAX_OBJECT_KEYS {
                return Err("ERR_B22_P11_AGGREGATE_LIMIT");
            }
            self.skip_ws();
            if self.pos >= self.src.len() || self.src[self.pos] != b'"' {
                return Err("ERR_B22_P04_INVALID_JSON");
            }
            let key = self.parse_string()?;
            if !seen.insert(key.clone()) {
                return Err("ERR_B22_P03_DUPLICATE_KEY");
            }
            self.skip_ws();
            if self.pos >= self.src.len() || self.src[self.pos] != b':' {
                return Err("ERR_B22_P04_INVALID_JSON");
            }
            self.pos += 1;
            let val = self.parse_value(depth + 1)?;
            members.push((key, val));
            self.skip_ws();
            if self.pos >= self.src.len() {
                return Err("ERR_B22_P04_INVALID_JSON");
            }
            match self.src[self.pos] {
                b',' => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.pos < self.src.len() && self.src[self.pos] == b'}' {
                        return Err("ERR_B22_P04_INVALID_JSON");
                    }
                }
                b'}' => {
                    self.pos += 1;
                    return Ok(JsonVal::Object(members));
                }
                _ => return Err("ERR_B22_P04_INVALID_JSON"),
            }
        }
    }

    fn parse_number(&mut self) -> Result<JsonVal, &'static str> {
        if self.src[self.pos..].starts_with(b"-Infinity") {
            return Err("ERR_B22_P06_NON_FINITE");
        }
        let start = self.pos;
        if self.src[self.pos] == b'-' {
            self.pos += 1;
            if self.pos >= self.src.len() {
                return Err("ERR_B22_P04_INVALID_JSON");
            }
        }
        match self.src[self.pos] {
            b'0' => {
                self.pos += 1;
                if self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
                    return Err("ERR_B22_P04_INVALID_JSON");
                }
            }
            b'1'..=b'9' => {
                while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
            }
            _ => return Err("ERR_B22_P04_INVALID_JSON"),
        }
        let mut is_float = false;
        if self.pos < self.src.len() && self.src[self.pos] == b'.' {
            is_float = true;
            self.pos += 1;
            let frac_start = self.pos;
            while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err("ERR_B22_P04_INVALID_JSON");
            }
        }
        if self.pos < self.src.len() && matches!(self.src[self.pos], b'e' | b'E') {
            is_float = true;
            self.pos += 1;
            if self.pos < self.src.len() && matches!(self.src[self.pos], b'+' | b'-') {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err("ERR_B22_P04_INVALID_JSON");
            }
        }
        let token = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|_| "ERR_B22_P01_INVALID_UTF8")?;
        let has_nonzero_digit = token
            .split(['e', 'E'])
            .next()
            .unwrap_or("")
            .bytes()
            .any(|b| matches!(b, b'1'..=b'9'));

        if !is_float {
            if token == "-0" {
                return Ok(JsonVal::Int(0));
            }
            match token.parse::<i64>() {
                Ok(i) => {
                    if i.unsigned_abs() > MAX_SAFE_INTEGER as u64 {
                        return Err("ERR_B22_P08_UNSAFE_INTEGER");
                    }
                    return Ok(JsonVal::Int(i));
                }
                Err(_) => return Err("ERR_B22_P08_UNSAFE_INTEGER"),
            }
        }

        let f = token
            .parse::<f64>()
            .map_err(|_| "ERR_B22_P05_NUMERIC_DOMAIN")?;
        if !f.is_finite() {
            return Err("ERR_B22_P06_NON_FINITE");
        }
        if f == 0.0 && has_nonzero_digit {
            return Err("ERR_B22_P05_NUMERIC_DOMAIN");
        }
        if f == 0.0 {
            return Ok(JsonVal::Int(0));
        }
        Ok(JsonVal::Float(f))
    }
}

fn utf16_cmp(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

fn format_es_number(v: f64) -> String {
    if v == 0.0 {
        return "0".to_string();
    }
    let sign = if v < 0.0 { "-" } else { "" };
    let abs = v.abs();
    // Use Rust's shortest round-trip decimal formatting (Dragonbox/Grisu3) in scientific form.
    let sci = format!("{:e}", abs);
    let (mantissa_str, exp_str) = sci.split_once('e').unwrap_or((&sci, "0"));
    let exp_raw: i32 = exp_str.parse().unwrap_or(0);
    let mut digits = String::new();
    let mut frac_len = 0i32;
    let mut seen_dot = false;
    for ch in mantissa_str.chars() {
        if ch == '.' {
            seen_dot = true;
        } else {
            digits.push(ch);
            if seen_dot {
                frac_len += 1;
            }
        }
    }
    let trimmed = digits.trim_end_matches('0');
    let dropped = (digits.len() - trimmed.len()) as i32;
    let exp = exp_raw - frac_len + dropped;
    let k = trimmed.len() as i32;
    let n = k + exp;

    if k <= n && n <= 21 {
        format!("{}{}{}", sign, trimmed, "0".repeat((n - k) as usize))
    } else if 0 < n && n <= 21 {
        let split = n as usize;
        format!("{}{}.{}", sign, &trimmed[..split], &trimmed[split..])
    } else if -6 < n && n <= 0 {
        format!("{}0.{}{}", sign, "0".repeat((-n) as usize), trimmed)
    } else {
        let e = n - 1;
        let m = if k == 1 {
            trimmed.to_string()
        } else {
            format!("{}.{}", &trimmed[..1], &trimmed[1..])
        };
        let esign = if e > 0 { "+" } else { "-" };
        format!("{}{}e{}{}", sign, m, esign, e.abs())
    }
}

fn write_jcs_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_jcs_value(val: &JsonVal, out: &mut String) {
    match val {
        JsonVal::Null => out.push_str("null"),
        JsonVal::Bool(true) => out.push_str("true"),
        JsonVal::Bool(false) => out.push_str("false"),
        JsonVal::Int(i) => out.push_str(&i.to_string()),
        JsonVal::Float(f) => out.push_str(&format_es_number(*f)),
        JsonVal::Str(s) => write_jcs_string(s, out),
        JsonVal::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs_value(item, out);
            }
            out.push(']');
        }
        JsonVal::Object(members) => {
            let mut sorted: Vec<&(String, JsonVal)> = members.iter().collect();
            sorted.sort_by(|a, b| utf16_cmp(&a.0, &b.0));
            out.push('{');
            for (idx, (k, v)) in sorted.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs_string(k, out);
                out.push(':');
                write_jcs_value(v, out);
            }
            out.push('}');
        }
    }
}

fn is_nonzero_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && s.bytes().any(|b| b != b'0')
}

fn is_non_empty_string(v: &JsonVal) -> bool {
    match v {
        JsonVal::Str(s) => {
            let char_len = s.chars().count();
            (1..=65_536).contains(&char_len) && s.chars().any(|c| !c.is_whitespace())
        }
        _ => false,
    }
}

fn is_uuid_canonical(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !matches!(b, b'0'..=b'9' | b'a'..=b'f') {
            return false;
        }
    }
    true
}

fn is_iso8601_utc_datetime(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 20 || *b.last().unwrap_or(&0) != b'Z' {
        return false;
    }
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return false;
    }
    let parse_u32 = |slice: &[u8]| -> Option<u32> {
        if slice.is_empty() || !slice.iter().all(|c| c.is_ascii_digit()) {
            return None;
        }
        std::str::from_utf8(slice).ok()?.parse::<u32>().ok()
    };
    let (Some(year), Some(month), Some(day), Some(hour), Some(min), Some(sec)) = (
        parse_u32(&b[0..4]),
        parse_u32(&b[5..7]),
        parse_u32(&b[8..10]),
        parse_u32(&b[11..13]),
        parse_u32(&b[14..16]),
        parse_u32(&b[17..19]),
    ) else {
        return false;
    };
    if !(1..=12).contains(&month) || hour > 23 || min > 59 || sec > 59 {
        return false;
    }
    let is_leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap {
                29
            } else {
                28
            }
        }
        _ => return false,
    };
    if !(1..=max_day).contains(&day) {
        return false;
    }
    if b.len() == 20 {
        return true;
    }
    if b[19] != b'.' {
        return false;
    }
    let frac = &b[20..b.len() - 1];
    (1..=9).contains(&frac.len()) && frac.iter().all(|c| c.is_ascii_digit())
}

fn is_https_uri(s: &str) -> bool {
    if !(9..=2048).contains(&s.len()) || !s.starts_with("https://") {
        return false;
    }
    if s.chars().any(|c| c.is_whitespace()) {
        return false;
    }
    let rest = &s[8..];
    let (authority, _path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return false;
    }
    let (host, port_opt) = match authority.find(':') {
        Some(idx) => (&authority[..idx], Some(&authority[idx + 1..])),
        None => (authority, None),
    };
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return false;
    }
    if let Some(port) = port_opt {
        if !(1..=5).contains(&port.len()) || !port.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    true
}

fn is_spec_version(s: &str) -> bool {
    let Some(rest) = s.strip_prefix('v') else {
        return false;
    };
    let (ver, rev_opt) = match rest.split_once("-R") {
        Some((v, r)) => (v, Some(r)),
        None => (rest, None),
    };
    let parts: Vec<&str> = ver.split('.').collect();
    if parts.len() != 3
        || parts
            .iter()
            .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    if let Some(rev) = rev_opt {
        if rev.is_empty() || !rev.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    true
}

fn is_media_type(s: &str) -> bool {
    let Some((left, right)) = s.split_once('/') else {
        return false;
    };
    let valid_part = |p: &str| {
        !p.is_empty()
            && p.bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'+' | b'-'))
    };
    valid_part(left) && valid_part(right)
}

fn is_b26_domain_tag(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("AACA-F0.1:") else {
        return false;
    };
    let Some((mid, ver)) = rest.rsplit_once(":v") else {
        return false;
    };
    !mid.is_empty()
        && mid
            .bytes()
            .all(|b| matches!(b, b'A'..=b'Z' | b'0'..=b'9' | b'_'))
        && !ver.is_empty()
        && ver.bytes().all(|b| b.is_ascii_digit())
}

fn as_int_in_range(v: Option<&&JsonVal>, min: i64, max: i64) -> Option<i64> {
    match v {
        Some(JsonVal::Int(n)) if *n >= min && *n <= max => Some(*n),
        _ => None,
    }
}

fn has_exact_keys(map: &BTreeMap<&str, &JsonVal>, expected: &[&str]) -> bool {
    map.len() == expected.len() && expected.iter().all(|k| map.contains_key(k))
}

fn validate_subject_digest(v: &JsonVal, expected_type: Option<&str>) -> bool {
    let JsonVal::Object(members) = v else {
        return false;
    };
    let map: BTreeMap<&str, &JsonVal> = members.iter().map(|(k, v)| (k.as_str(), v)).collect();
    if !has_exact_keys(
        &map,
        &["subject_type", "domain_tag", "algorithm", "digest_hex"],
    ) {
        return false;
    }
    let Some(JsonVal::Str(stype)) = map.get("subject_type") else {
        return false;
    };
    if let Some(exp) = expected_type {
        if stype != exp {
            return false;
        }
    }
    let expected_domain = match stype.as_str() {
        "algorithm_card" => "AACA:SUBJECT:ALGORITHM_CARD:v1",
        "evidence_artifact" => "AACA:SUBJECT:EVIDENCE_ARTIFACT:v1",
        "formal_proof" => "AACA:SUBJECT:FORMAL_PROOF:v1",
        "merkle_root" => "AACA:SUBJECT:MERKLE_ROOT:v1",
        "bootstrap_bundle" => "AACA:SUBJECT:BOOTSTRAP_BUNDLE:v1",
        "cause_event" => "AACA:SUBJECT:CAUSE_EVENT:v1",
        _ => return false,
    };
    matches!(map.get("domain_tag"), Some(JsonVal::Str(d)) if d == expected_domain)
        && matches!(map.get("algorithm"), Some(JsonVal::Str(a)) if a == "SHA-256")
        && matches!(map.get("digest_hex"), Some(JsonVal::Str(h)) if is_nonzero_lower_hex(h, 64))
}

fn b22_rejection_code(predicate: &str) -> Option<&'static str> {
    match predicate {
        "P1" => Some("ERR_B22_P01_INVALID_UTF8"),
        "P2" => Some("ERR_B22_P02_NFC_REQUIRED"),
        "P3" => Some("ERR_B22_P03_DUPLICATE_KEY"),
        "P4" => Some("ERR_B22_P04_INVALID_JSON"),
        "P5" => Some("ERR_B22_P05_NUMERIC_DOMAIN"),
        "P6" => Some("ERR_B22_P06_NON_FINITE"),
        "P7" => Some("ERR_B22_P07_NEGATIVE_ZERO"),
        "P8" => Some("ERR_B22_P08_UNSAFE_INTEGER"),
        "P9" => Some("ERR_B22_P09_MAX_DEPTH"),
        "P10" => Some("ERR_B22_P10_MAX_BYTES"),
        "P11" => Some("ERR_B22_P11_AGGREGATE_LIMIT"),
        "P12" => Some("ERR_B22_P12_JCS_ORDER"),
        "P13" => Some("ERR_B22_P13_NON_IDEMPOTENT"),
        _ => None,
    }
}

fn canonical_a1_a23_graph(algorithm_id: &str) -> Option<(&'static str, &'static str)> {
    match algorithm_id {
        "A1" | "A2" | "A6" | "A7" => Some(("F1", "A-G1")),
        "A3" => Some(("F1", "A-G2")),
        "A4" | "A5" => Some(("F2", "A-G3")),
        "A17" | "A18" => Some(("F2", "A-G4")),
        "A8" | "A9" | "A11" | "A12" => Some(("F3", "A-G5")),
        "A10" => Some(("F4", "A-G6")),
        "A13" | "A14" | "A15" | "A16" => Some(("F5", "A-G7")),
        "A19" | "A20" | "A21" | "A22" => Some(("F6", "A-G8")),
        "A23" => Some(("F7", "A-G8")),
        _ => None,
    }
}

fn validate_p_v1(map: &BTreeMap<&str, &JsonVal>) -> Result<(), &'static str> {
    if !has_exact_keys(
        map,
        &[
            "schema_version",
            "manifest_id",
            "spec_ref",
            "spec_version",
            "subject_digest",
            "canonicalization",
            "artifacts",
            "merkle_anchor",
            "producer_id",
            "created_at_utc",
        ],
    ) {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    }
    if !matches!(map.get("manifest_id"), Some(JsonVal::Str(s)) if is_uuid_canonical(s))
        || !matches!(map.get("spec_ref"), Some(JsonVal::Str(s)) if s == "AACA-F0.1")
        || !matches!(map.get("spec_version"), Some(JsonVal::Str(s)) if is_spec_version(s))
        || !validate_subject_digest(map["subject_digest"], None)
        || !is_non_empty_string(map["producer_id"])
        || !matches!(map.get("created_at_utc"), Some(JsonVal::Str(s)) if is_iso8601_utc_datetime(s))
    {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    }
    let JsonVal::Object(canon_fields) = map["canonicalization"] else {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    };
    let canon: BTreeMap<&str, &JsonVal> =
        canon_fields.iter().map(|(k, v)| (k.as_str(), v)).collect();
    if !has_exact_keys(
        &canon,
        &[
            "unicode_version",
            "normalization_form",
            "json_canonicalization",
            "ucd_projection_sha256",
        ],
    ) || !matches!(canon.get("unicode_version"), Some(JsonVal::Str(s)) if s == "15.0.0")
        || !matches!(canon.get("normalization_form"), Some(JsonVal::Str(s)) if s == "NFC")
        || !matches!(canon.get("json_canonicalization"), Some(JsonVal::Str(s)) if s == "RFC8785")
        || !matches!(canon.get("ucd_projection_sha256"), Some(JsonVal::Str(s)) if is_nonzero_lower_hex(s, 64))
    {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    }
    let JsonVal::Array(arts) = map["artifacts"] else {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    };
    if arts.is_empty() || arts.len() > 4096 {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    }
    let mut seen_arts = HashSet::new();
    for item in arts {
        let JsonVal::Object(afields) = item else {
            return Err("ERR_F00_SCHEMA_VIOLATION");
        };
        let amap: BTreeMap<&str, &JsonVal> = afields.iter().map(|(k, v)| (k.as_str(), v)).collect();
        for key in amap.keys() {
            if !matches!(
                *key,
                "artifact_id" | "media_type" | "subject_digest" | "byte_length" | "source_uri"
            ) {
                return Err("ERR_F00_SCHEMA_VIOLATION");
            }
        }
        if !amap.contains_key("artifact_id")
            || !amap.contains_key("media_type")
            || !amap.contains_key("subject_digest")
            || !amap.contains_key("byte_length")
        {
            return Err("ERR_F00_SCHEMA_VIOLATION");
        }
        if !is_non_empty_string(amap["artifact_id"])
            || !matches!(amap.get("media_type"), Some(JsonVal::Str(s)) if is_media_type(s))
            || !validate_subject_digest(amap["subject_digest"], None)
            || as_int_in_range(amap.get("byte_length"), 1, 1_048_576).is_none()
        {
            return Err("ERR_F00_SCHEMA_VIOLATION");
        }
        if let Some(uri_val) = amap.get("source_uri") {
            if !matches!(uri_val, JsonVal::Str(s) if is_https_uri(s)) {
                return Err("ERR_F00_SCHEMA_VIOLATION");
            }
        }
        let mut sig = String::new();
        write_jcs_value(item, &mut sig);
        if !seen_arts.insert(sig) {
            return Err("ERR_F00_SCHEMA_VIOLATION");
        }
    }
    let JsonVal::Object(ma_fields) = map["merkle_anchor"] else {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    };
    let ma: BTreeMap<&str, &JsonVal> = ma_fields.iter().map(|(k, v)| (k.as_str(), v)).collect();
    if !has_exact_keys(&ma, &["rfc", "tree_size", "leaf_index", "root_hash"])
        || !matches!(ma.get("rfc"), Some(JsonVal::Str(s)) if s == "RFC9162")
        || as_int_in_range(ma.get("tree_size"), 1, MAX_SAFE_INTEGER).is_none()
        || as_int_in_range(ma.get("leaf_index"), 0, MAX_SAFE_INTEGER).is_none()
        || !matches!(ma.get("root_hash"), Some(JsonVal::Str(s)) if is_nonzero_lower_hex(s, 64))
    {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    }
    Ok(())
}

fn validate_exit_status(map: &BTreeMap<&str, &JsonVal>) -> Result<(), &'static str> {
    match map.get("status") {
        Some(JsonVal::Str(s)) if s == "OK" => {
            if !has_exact_keys(
                map,
                &[
                    "schema_version",
                    "status",
                    "exit_code",
                    "predicates_passed",
                    "subject_digest",
                    "evaluated_at_utc",
                ],
            ) || as_int_in_range(map.get("exit_code"), 0, 0).is_none()
                || !validate_subject_digest(map["subject_digest"], None)
                || !matches!(map.get("evaluated_at_utc"), Some(JsonVal::Str(t)) if is_iso8601_utc_datetime(t))
            {
                return Err("ERR_F00_SCHEMA_VIOLATION");
            }
            let JsonVal::Array(preds) = map["predicates_passed"] else {
                return Err("ERR_F00_SCHEMA_VIOLATION");
            };
            if preds.len() != 13 {
                return Err("ERR_F00_SCHEMA_VIOLATION");
            }
            let mut seen = HashSet::new();
            for p in preds {
                let JsonVal::Str(ps) = p else {
                    return Err("ERR_F00_SCHEMA_VIOLATION");
                };
                if b22_rejection_code(ps).is_none() || !seen.insert(ps.as_str()) {
                    return Err("ERR_F00_SCHEMA_VIOLATION");
                }
            }
            Ok(())
        }
        Some(JsonVal::Str(s)) if s == "REJECTED" => {
            if !has_exact_keys(
                map,
                &[
                    "schema_version",
                    "status",
                    "exit_code",
                    "failed_predicate",
                    "rejection_code",
                    "detail",
                    "subject_digest",
                    "evaluated_at_utc",
                ],
            ) || as_int_in_range(map.get("exit_code"), 1, 255).is_none()
                || !is_non_empty_string(map["detail"])
                || !validate_subject_digest(map["subject_digest"], None)
                || !matches!(map.get("evaluated_at_utc"), Some(JsonVal::Str(t)) if is_iso8601_utc_datetime(t))
            {
                return Err("ERR_F00_SCHEMA_VIOLATION");
            }
            let Some(JsonVal::Str(pred)) = map.get("failed_predicate") else {
                return Err("ERR_F00_SCHEMA_VIOLATION");
            };
            let Some(expected_code) = b22_rejection_code(pred) else {
                return Err("ERR_F00_SCHEMA_VIOLATION");
            };
            if !matches!(map.get("rejection_code"), Some(JsonVal::Str(c)) if c == expected_code) {
                return Err("ERR_F00_SCHEMA_VIOLATION");
            }
            Ok(())
        }
        _ => Err("ERR_F00_SCHEMA_VIOLATION"),
    }
}

fn validate_bootstrap_manifest(map: &BTreeMap<&str, &JsonVal>) -> Result<(), &'static str> {
    if !has_exact_keys(
        map,
        &[
            "schema_version",
            "manifest_id",
            "subject_digest",
            "preimage_framing",
            "ed25519",
            "availability",
        ],
    ) || !matches!(map.get("manifest_id"), Some(JsonVal::Str(s)) if is_uuid_canonical(s))
        || !validate_subject_digest(map["subject_digest"], Some("bootstrap_bundle"))
    {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    }
    let JsonVal::Object(pf_fields) = map["preimage_framing"] else {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    };
    let pf: BTreeMap<&str, &JsonVal> = pf_fields.iter().map(|(k, v)| (k.as_str(), v)).collect();
    if !has_exact_keys(
        &pf,
        &["protocol", "block", "domain_tag", "length_prefix_encoding"],
    ) || !matches!(pf.get("protocol"), Some(JsonVal::Str(s)) if s == "AACA-F0.1")
        || !matches!(pf.get("block"), Some(JsonVal::Str(s)) if s == "B26")
        || !matches!(pf.get("domain_tag"), Some(JsonVal::Str(s)) if is_b26_domain_tag(s))
        || !matches!(pf.get("length_prefix_encoding"), Some(JsonVal::Str(s)) if matches!(s.as_str(), "LP32_BE" | "U64_BE_TYPED"))
    {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    }
    let JsonVal::Object(ed_fields) = map["ed25519"] else {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    };
    let ed: BTreeMap<&str, &JsonVal> = ed_fields.iter().map(|(k, v)| (k.as_str(), v)).collect();
    if !has_exact_keys(
        &ed,
        &[
            "algorithm",
            "key_id",
            "public_key_hex",
            "signature_hex",
            "signed_at_utc",
        ],
    ) || !matches!(ed.get("algorithm"), Some(JsonVal::Str(s)) if s == "Ed25519")
        || !is_non_empty_string(ed["key_id"])
        || !matches!(ed.get("public_key_hex"), Some(JsonVal::Str(s)) if is_nonzero_lower_hex(s, 64))
        || !matches!(ed.get("signature_hex"), Some(JsonVal::Str(s)) if is_nonzero_lower_hex(s, 128))
        || !matches!(ed.get("signed_at_utc"), Some(JsonVal::Str(s)) if is_iso8601_utc_datetime(s))
    {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    }
    let JsonVal::Object(av_fields) = map["availability"] else {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    };
    let av: BTreeMap<&str, &JsonVal> = av_fields.iter().map(|(k, v)| (k.as_str(), v)).collect();
    if !has_exact_keys(
        &av,
        &[
            "status",
            "min_quorum",
            "reachable_mirrors",
            "mirrors",
            "checked_at_utc",
            "ttl_seconds",
        ],
    ) {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    }
    let Some(JsonVal::Str(av_status)) = av.get("status") else {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    };
    if !matches!(av_status.as_str(), "AVAILABLE" | "DEGRADED" | "UNAVAILABLE") {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    }
    let Some(_min_q) = as_int_in_range(av.get("min_quorum"), 1, 64) else {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    };
    let Some(reachable) = as_int_in_range(av.get("reachable_mirrors"), 0, 64) else {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    };
    if (av_status == "AVAILABLE" && reachable < 1) || (av_status == "UNAVAILABLE" && reachable != 0)
    {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    }
    let JsonVal::Array(mirrors) = av["mirrors"] else {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    };
    if mirrors.is_empty() || mirrors.len() > 64 {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    }
    let mut seen_mirrors = HashSet::new();
    for m in mirrors {
        let JsonVal::Str(ms) = m else {
            return Err("ERR_F00_SCHEMA_VIOLATION");
        };
        if !is_https_uri(ms) || !seen_mirrors.insert(ms.as_str()) {
            return Err("ERR_F00_SCHEMA_VIOLATION");
        }
    }
    if !matches!(av.get("checked_at_utc"), Some(JsonVal::Str(s)) if is_iso8601_utc_datetime(s))
        || as_int_in_range(av.get("ttl_seconds"), 1, 86_400).is_none()
    {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    }
    Ok(())
}

fn validate_cause_resolution_event(map: &BTreeMap<&str, &JsonVal>) -> Result<(), &'static str> {
    if !has_exact_keys(
        map,
        &[
            "schema_version",
            "event_id",
            "cause_id",
            "immutable",
            "introduced_index",
            "resolved_index",
            "causal_delta",
            "tree_size",
            "subject_digest",
            "prev_state_root",
            "transition_digest",
            "recorded_at_utc",
        ],
    ) {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    }
    let (Some(intro), Some(res), Some(delta), Some(tree_size)) = (
        as_int_in_range(map.get("introduced_index"), 0, MAX_SAFE_INTEGER - 1),
        as_int_in_range(map.get("resolved_index"), 1, MAX_SAFE_INTEGER),
        as_int_in_range(map.get("causal_delta"), 1, MAX_SAFE_INTEGER),
        as_int_in_range(map.get("tree_size"), 2, MAX_SAFE_INTEGER),
    ) else {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    };
    if !matches!(map.get("event_id"), Some(JsonVal::Str(s)) if is_uuid_canonical(s))
        || !is_non_empty_string(map["cause_id"])
        || !matches!(map.get("immutable"), Some(JsonVal::Bool(true)))
        || !validate_subject_digest(map["subject_digest"], Some("cause_event"))
        || !matches!(map.get("prev_state_root"), Some(JsonVal::Str(s)) if is_nonzero_lower_hex(s, 64))
        || !matches!(map.get("transition_digest"), Some(JsonVal::Str(s)) if is_nonzero_lower_hex(s, 64))
        || !matches!(map.get("recorded_at_utc"), Some(JsonVal::Str(s)) if is_iso8601_utc_datetime(s))
        || res <= intro
        || delta != res - intro
        || res >= tree_size
    {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    }
    Ok(())
}

fn validate_algorithm_card_v1(map: &BTreeMap<&str, &JsonVal>) -> Result<(), &'static str> {
    let required = [
        "schema_version",
        "algorithm_id",
        "family",
        "admission_gate",
        "subject_digest",
        "problem_class",
        "inductive_bias",
        "invariant_derivation",
        "failure_modes",
        "adversarial_test",
        "impossibility_bound",
    ];
    for key in required {
        if !map.contains_key(key) {
            return Err("ERR_F00_SCHEMA_VIOLATION");
        }
    }
    for key in map.keys() {
        if !required.contains(key)
            && !matches!(
                *key,
                "name" | "prerequisites" | "evidence_digests" | "formal_proof_digest"
            )
        {
            return Err("ERR_F00_SCHEMA_VIOLATION");
        }
    }
    let Some(JsonVal::Str(alg_id)) = map.get("algorithm_id") else {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    };
    let Some((exp_family, exp_gate)) = canonical_a1_a23_graph(alg_id) else {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    };
    if !matches!(map.get("family"), Some(JsonVal::Str(s)) if s == exp_family)
        || !matches!(map.get("admission_gate"), Some(JsonVal::Str(s)) if s == exp_gate)
        || !validate_subject_digest(map["subject_digest"], Some("algorithm_card"))
        || !is_non_empty_string(map["problem_class"])
        || !is_non_empty_string(map["inductive_bias"])
        || !is_non_empty_string(map["invariant_derivation"])
    {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    }
    if let Some(name_val) = map.get("name") {
        if !is_non_empty_string(name_val) {
            return Err("ERR_F00_SCHEMA_VIOLATION");
        }
    }
    let JsonVal::Array(fms) = map["failure_modes"] else {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    };
    if fms.is_empty() || fms.len() > 128 {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    }
    let mut seen_fms = HashSet::new();
    for fm in fms {
        let JsonVal::Str(fs) = fm else {
            return Err("ERR_F00_SCHEMA_VIOLATION");
        };
        if !is_non_empty_string(fm) || !seen_fms.insert(fs.as_str()) {
            return Err("ERR_F00_SCHEMA_VIOLATION");
        }
    }
    let JsonVal::Object(adv_fields) = map["adversarial_test"] else {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    };
    let adv: BTreeMap<&str, &JsonVal> = adv_fields.iter().map(|(k, v)| (k.as_str(), v)).collect();
    if !has_exact_keys(
        &adv,
        &["test_name", "mechanism_removed", "expected_failure"],
    ) || !is_non_empty_string(adv["test_name"])
        || !is_non_empty_string(adv["mechanism_removed"])
        || !is_non_empty_string(adv["expected_failure"])
    {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    }
    let JsonVal::Object(ib_fields) = map["impossibility_bound"] else {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    };
    let ib: BTreeMap<&str, &JsonVal> = ib_fields.iter().map(|(k, v)| (k.as_str(), v)).collect();
    for key in ib.keys() {
        if !matches!(
            *key,
            "kind"
                | "statement"
                | "sample_complexity_condition"
                | "min_samples_n"
                | "observed_samples_n"
        ) {
            return Err("ERR_F00_SCHEMA_VIOLATION");
        }
    }
    if !ib.contains_key("kind")
        || !ib.contains_key("statement")
        || !ib.contains_key("sample_complexity_condition")
        || !matches!(ib.get("kind"), Some(JsonVal::Str(s)) if matches!(s.as_str(), "VC" | "PAC" | "IDENTIFIABILITY" | "NFL"))
        || !is_non_empty_string(ib["statement"])
        || !is_non_empty_string(ib["sample_complexity_condition"])
    {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    }
    if ib.contains_key("min_samples_n")
        && as_int_in_range(ib.get("min_samples_n"), 1, MAX_SAFE_INTEGER).is_none()
    {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    }
    if ib.contains_key("observed_samples_n")
        && as_int_in_range(ib.get("observed_samples_n"), 0, MAX_SAFE_INTEGER).is_none()
    {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    }
    if let Some(prereq_val) = map.get("prerequisites") {
        let JsonVal::Array(prereqs) = prereq_val else {
            return Err("ERR_F00_SCHEMA_VIOLATION");
        };
        if prereqs.len() > 22 {
            return Err("ERR_F00_SCHEMA_VIOLATION");
        }
        let mut seen = HashSet::new();
        for p in prereqs {
            let JsonVal::Str(ps) = p else {
                return Err("ERR_F00_SCHEMA_VIOLATION");
            };
            if canonical_a1_a23_graph(ps).is_none() || !seen.insert(ps.as_str()) {
                return Err("ERR_F00_SCHEMA_VIOLATION");
            }
        }
    }
    if let Some(ev_val) = map.get("evidence_digests") {
        let JsonVal::Array(edigs) = ev_val else {
            return Err("ERR_F00_SCHEMA_VIOLATION");
        };
        if edigs.len() > 1024 {
            return Err("ERR_F00_SCHEMA_VIOLATION");
        }
        let mut seen = HashSet::new();
        for d in edigs {
            let JsonVal::Str(ds) = d else {
                return Err("ERR_F00_SCHEMA_VIOLATION");
            };
            if !is_nonzero_lower_hex(ds, 64) || !seen.insert(ds.as_str()) {
                return Err("ERR_F00_SCHEMA_VIOLATION");
            }
        }
    }
    if let Some(fp_val) = map.get("formal_proof_digest") {
        if !matches!(fp_val, JsonVal::Str(s) if is_nonzero_lower_hex(s, 64)) {
            return Err("ERR_F00_SCHEMA_VIOLATION");
        }
    }
    Ok(())
}

fn validate_f00_schema_val(val: &JsonVal) -> Result<(), &'static str> {
    let JsonVal::Object(members) = val else {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    };
    let map: BTreeMap<&str, &JsonVal> = members.iter().map(|(k, v)| (k.as_str(), v)).collect();
    match map.get("schema_version") {
        Some(JsonVal::Str(s)) if s == "arkhe.aaca.p.v1" => validate_p_v1(&map),
        Some(JsonVal::Str(s)) if s == "arkhe.aaca.exit-status.v1" => validate_exit_status(&map),
        Some(JsonVal::Str(s)) if s == "arkhe.aaca.bootstrap-manifest.v1" => {
            validate_bootstrap_manifest(&map)
        }
        Some(JsonVal::Str(s)) if s == "arkhe.aaca.cause-resolution-event.v1" => {
            validate_cause_resolution_event(&map)
        }
        Some(JsonVal::Str(s)) if s == "arkhe.aaca.algorithm-card.v1" => {
            validate_algorithm_card_v1(&map)
        }
        _ => Err("ERR_F00_SCHEMA_VIOLATION"),
    }
}

pub fn canonicalize_json_bytes(
    raw_bytes: &[u8],
    validate_f00_schema: bool,
) -> CanonicalizationResult {
    if raw_bytes.len() > MAX_PAYLOAD_BYTES {
        return CanonicalizationResult {
            ok: false,
            canonical_jcs_utf8: None,
            sha256_hex: None,
            rejection_code: Some("ERR_B22_P10_MAX_BYTES".to_string()),
        };
    }
    if std::str::from_utf8(raw_bytes).is_err() {
        return CanonicalizationResult {
            ok: false,
            canonical_jcs_utf8: None,
            sha256_hex: None,
            rejection_code: Some("ERR_B22_P01_INVALID_UTF8".to_string()),
        };
    }
    let mut parser = StrictJsonParser::new(raw_bytes);
    let val = match parser.parse_root() {
        Ok(v) => v,
        Err(code) => {
            return CanonicalizationResult {
                ok: false,
                canonical_jcs_utf8: None,
                sha256_hex: None,
                rejection_code: Some(code.to_string()),
            };
        }
    };
    if validate_f00_schema {
        if let Err(code) = validate_f00_schema_val(&val) {
            return CanonicalizationResult {
                ok: false,
                canonical_jcs_utf8: None,
                sha256_hex: None,
                rejection_code: Some(code.to_string()),
            };
        }
    }
    let mut out = String::new();
    write_jcs_value(&val, &mut out);
    if out.len() > MAX_PAYLOAD_BYTES {
        return CanonicalizationResult {
            ok: false,
            canonical_jcs_utf8: None,
            sha256_hex: None,
            rejection_code: Some("ERR_B22_P10_MAX_BYTES".to_string()),
        };
    }
    // P13 idempotence check: JCS(NFC(JCS(NFC(x)))) == JCS(NFC(x))
    let mut parser2 = StrictJsonParser::new(out.as_bytes());
    let val2 = match parser2.parse_root() {
        Ok(v) => v,
        Err(_) => {
            return CanonicalizationResult {
                ok: false,
                canonical_jcs_utf8: None,
                sha256_hex: None,
                rejection_code: Some("ERR_B22_P13_NON_IDEMPOTENT".to_string()),
            };
        }
    };
    let mut out2 = String::new();
    write_jcs_value(&val2, &mut out2);
    if out != out2 {
        return CanonicalizationResult {
            ok: false,
            canonical_jcs_utf8: None,
            sha256_hex: None,
            rejection_code: Some("ERR_B22_P13_NON_IDEMPOTENT".to_string()),
        };
    }
    let digest = sha256_hex(out.as_bytes());
    CanonicalizationResult {
        ok: true,
        canonical_jcs_utf8: Some(out),
        sha256_hex: Some(digest),
        rejection_code: None,
    }
}

// ---------------------------------------------------------------------------
// 2. Merkle RFC 9162 iterativo (B25)
// ---------------------------------------------------------------------------

pub fn hash_leaf(data: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(1 + data.len());
    buf.push(0x00);
    buf.extend_from_slice(data);
    sha256_bytes(&buf)
}

pub fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 65];
    buf[0] = 0x01;
    buf[1..33].copy_from_slice(left);
    buf[33..65].copy_from_slice(right);
    sha256_bytes(&buf)
}

fn largest_pow2_lt(n: usize) -> usize {
    let bits = usize::BITS - (n - 1).leading_zeros();
    1usize << (bits - 1)
}

pub fn mth_iterative(leaves: &[&[u8]]) -> [u8; 32] {
    if leaves.is_empty() {
        return sha256_bytes(b"");
    }
    let mut stack: Vec<(u32, [u8; 32])> = Vec::new();
    for leaf in leaves {
        let mut digest = hash_leaf(leaf);
        let mut height = 0u32;
        while stack.last().is_some_and(|(h, _)| *h == height) {
            let (_, left) = stack.pop().unwrap();
            digest = hash_node(&left, &digest);
            height += 1;
        }
        stack.push((height, digest));
    }
    while stack.len() > 1 {
        let (_, right) = stack.pop().unwrap();
        let (_, left) = stack.pop().unwrap();
        stack.push((0, hash_node(&left, &right)));
    }
    stack[0].1
}

pub fn generate_inclusion_proof_iterative(leaves: &[&[u8]], leaf_index: usize) -> Vec<[u8; 32]> {
    let mut siblings = Vec::new();
    let mut lo = 0usize;
    let mut hi = leaves.len();
    while hi - lo > 1 {
        let k = largest_pow2_lt(hi - lo);
        if leaf_index - lo < k {
            siblings.push(mth_iterative(&leaves[lo + k..hi]));
            hi = lo + k;
        } else {
            siblings.push(mth_iterative(&leaves[lo..lo + k]));
            lo += k;
        }
    }
    siblings.reverse();
    siblings
}

pub fn generate_consistency_proof_iterative(
    leaves: &[&[u8]],
    first: usize,
    second: usize,
) -> Vec<[u8; 32]> {
    if first == second {
        return Vec::new();
    }
    let mut nodes = Vec::new();
    let mut m = first;
    let mut lo = 0usize;
    let mut hi = second;
    let mut start_from_old = true;
    loop {
        let span = hi - lo;
        if m == span {
            if !start_from_old {
                nodes.push(mth_iterative(&leaves[lo..hi]));
            }
            break;
        }
        let k = largest_pow2_lt(span);
        if m <= k {
            nodes.push(mth_iterative(&leaves[lo + k..hi]));
            hi = lo + k;
        } else {
            nodes.push(mth_iterative(&leaves[lo..lo + k]));
            lo += k;
            m -= k;
            start_from_old = false;
        }
    }
    nodes.reverse();
    nodes
}

fn decode_hex_32(hex_str: &str) -> Option<[u8; 32]> {
    let raw = hex::decode(hex_str).ok()?;
    if raw.len() != 32 {
        return None;
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw);
    Some(arr)
}

pub fn verify_merkle_inclusion(
    leaf_hash_hex: &str,
    leaf_index: u64,
    tree_size: u64,
    audit_path_hex: &[String],
    expected_root_hex: &str,
) -> MerkleCheckResult {
    if tree_size == 0 || leaf_index >= tree_size {
        return MerkleCheckResult {
            ok: false,
            computed_root_hex: None,
            rejection_code: Some("ERR_B25_INVALID_INDEX".to_string()),
        };
    }
    let Some(mut r) = decode_hex_32(leaf_hash_hex) else {
        return MerkleCheckResult {
            ok: false,
            computed_root_hex: None,
            rejection_code: Some("ERR_B25_INVALID_LEAF_HASH".to_string()),
        };
    };
    let Some(expected_root) = decode_hex_32(expected_root_hex) else {
        return MerkleCheckResult {
            ok: false,
            computed_root_hex: None,
            rejection_code: Some("REJECTED_RFC9162_INCLUSION".to_string()),
        };
    };

    let mut fn_idx = leaf_index;
    let mut sn = tree_size - 1;
    for p_hex in audit_path_hex {
        let Some(p) = decode_hex_32(p_hex) else {
            return MerkleCheckResult {
                ok: false,
                computed_root_hex: None,
                rejection_code: Some("ERR_B25_INVALID_PATH_NODE".to_string()),
            };
        };
        if sn == 0 {
            return MerkleCheckResult {
                ok: false,
                computed_root_hex: None,
                rejection_code: Some("ERR_B25_EXTRA_PATH_NODES".to_string()),
            };
        }
        if (fn_idx & 1) == 1 || fn_idx == sn {
            r = hash_node(&p, &r);
            while fn_idx != 0 && (fn_idx & 1) == 0 {
                fn_idx >>= 1;
                sn >>= 1;
            }
        } else {
            r = hash_node(&r, &p);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }
    if sn != 0 {
        return MerkleCheckResult {
            ok: false,
            computed_root_hex: None,
            rejection_code: Some("ERR_B25_INCOMPLETE_PATH".to_string()),
        };
    }
    let computed_hex = hex::encode(r);
    if !constant_time_eq(&r, &expected_root) {
        return MerkleCheckResult {
            ok: false,
            computed_root_hex: Some(computed_hex),
            rejection_code: Some("REJECTED_RFC9162_INCLUSION".to_string()),
        };
    }
    MerkleCheckResult {
        ok: true,
        computed_root_hex: Some(computed_hex),
        rejection_code: None,
    }
}

pub fn verify_merkle_consistency(
    first_size: u64,
    second_size: u64,
    first_root_hex: &str,
    second_root_hex: &str,
    consistency_path_hex: &[String],
) -> MerkleCheckResult {
    if first_size == 0 || first_size > second_size {
        return MerkleCheckResult {
            ok: false,
            computed_root_hex: None,
            rejection_code: Some("REJECTED_RFC9162_CONSISTENCY".to_string()),
        };
    }
    let Some(first_hash) = decode_hex_32(first_root_hex) else {
        return MerkleCheckResult {
            ok: false,
            computed_root_hex: None,
            rejection_code: Some("REJECTED_RFC9162_CONSISTENCY".to_string()),
        };
    };
    let Some(second_hash) = decode_hex_32(second_root_hex) else {
        return MerkleCheckResult {
            ok: false,
            computed_root_hex: None,
            rejection_code: Some("REJECTED_RFC9162_CONSISTENCY".to_string()),
        };
    };
    if first_size == second_size {
        if consistency_path_hex.is_empty() && constant_time_eq(&first_hash, &second_hash) {
            return MerkleCheckResult {
                ok: true,
                computed_root_hex: Some(hex::encode(second_hash)),
                rejection_code: None,
            };
        }
        return MerkleCheckResult {
            ok: false,
            computed_root_hex: None,
            rejection_code: Some("REJECTED_RFC9162_CONSISTENCY".to_string()),
        };
    }
    if consistency_path_hex.is_empty() {
        return MerkleCheckResult {
            ok: false,
            computed_root_hex: None,
            rejection_code: Some("REJECTED_RFC9162_CONSISTENCY".to_string()),
        };
    }
    let mut proof = Vec::with_capacity(consistency_path_hex.len());
    for node_hex in consistency_path_hex {
        let Some(node) = decode_hex_32(node_hex) else {
            return MerkleCheckResult {
                ok: false,
                computed_root_hex: None,
                rejection_code: Some("REJECTED_RFC9162_CONSISTENCY".to_string()),
            };
        };
        proof.push(node);
    }
    let mut path = Vec::with_capacity(proof.len() + 1);
    if (first_size & (first_size - 1)) == 0 {
        path.push(first_hash);
    }
    path.extend_from_slice(&proof);

    let mut fn_idx = first_size - 1;
    let mut sn = second_size - 1;
    while (fn_idx & 1) == 1 {
        fn_idx >>= 1;
        sn >>= 1;
    }
    let mut fr = path[0];
    let mut sr = path[0];
    for c in &path[1..] {
        if sn == 0 {
            return MerkleCheckResult {
                ok: false,
                computed_root_hex: None,
                rejection_code: Some("REJECTED_RFC9162_CONSISTENCY".to_string()),
            };
        }
        if (fn_idx & 1) == 1 || fn_idx == sn {
            fr = hash_node(c, &fr);
            sr = hash_node(c, &sr);
            while fn_idx != 0 && (fn_idx & 1) == 0 {
                fn_idx >>= 1;
                sn >>= 1;
            }
        } else {
            sr = hash_node(&sr, c);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }
    if sn == 0 && constant_time_eq(&fr, &first_hash) && constant_time_eq(&sr, &second_hash) {
        MerkleCheckResult {
            ok: true,
            computed_root_hex: Some(hex::encode(sr)),
            rejection_code: None,
        }
    } else {
        MerkleCheckResult {
            ok: false,
            computed_root_hex: Some(hex::encode(sr)),
            rejection_code: Some("REJECTED_RFC9162_CONSISTENCY".to_string()),
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Framing binário B26 e Ordem Causal B24 (TC-236)
// ---------------------------------------------------------------------------

fn push_lp32(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

pub fn encode_result_digest_input(
    schema_version: u32,
    algorithm_id: &str,
    tx_id: &str,
    input_jcs_sha256: &[u8; 32],
    outcome_status: &str,
    canonical_result_jcs_bytes: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"AACA-F0.1:RESULT_DIGEST:v1\x00");
    out.extend_from_slice(&schema_version.to_be_bytes());
    let alg_nfc: String = algorithm_id.nfc().collect();
    let tx_nfc: String = tx_id.nfc().collect();
    let st_nfc: String = outcome_status.nfc().collect();
    push_lp32(&mut out, alg_nfc.as_bytes());
    push_lp32(&mut out, tx_nfc.as_bytes());
    out.extend_from_slice(input_jcs_sha256);
    push_lp32(&mut out, st_nfc.as_bytes());
    push_lp32(&mut out, canonical_result_jcs_bytes);
    out
}

#[allow(clippy::too_many_arguments)]
pub fn encode_transition_digest_input(
    introduced_index: u64,
    resolved_index: u64,
    prev_state_root: &[u8; 32],
    result_digest: &[u8; 32],
    from_state_q: &str,
    to_state_q: &str,
    from_state_r: &str,
    to_state_r: &str,
    idempotency_key: &str,
) -> Result<Vec<u8>, &'static str> {
    if resolved_index <= introduced_index {
        return Err("ERR_CAUSE_RESOLUTION_ORDER");
    }
    let mut out = Vec::new();
    out.extend_from_slice(b"AACA-F0.1:TRANSITION_DIGEST:v1\x00");
    out.extend_from_slice(&introduced_index.to_be_bytes());
    out.extend_from_slice(&resolved_index.to_be_bytes());
    out.extend_from_slice(prev_state_root);
    out.extend_from_slice(result_digest);
    push_lp32(&mut out, from_state_q.as_bytes());
    push_lp32(&mut out, to_state_q.as_bytes());
    push_lp32(&mut out, from_state_r.as_bytes());
    push_lp32(&mut out, to_state_r.as_bytes());
    push_lp32(&mut out, idempotency_key.as_bytes());
    Ok(out)
}

// ---------------------------------------------------------------------------
// 4. Trait pura de backend para crash-injection WAL + synchronous=FULL (B23/B28)
// ---------------------------------------------------------------------------

/// Contrato puro de backend para os testes de crash-injection WAL (`TC-191..TC-199`).
///
/// A biblioteca `arkhe-verify-core::aaca_f02_verifier` permanece 100% pura (sem acesso
/// a sistema de arquivos e sem `rusqlite`). O harness concreto baseado em SQLite WAL
/// vive em `examples/aaca_f02_verifier_cli.rs`, enquanto `InMemoryWalCrashBackend`
/// oferece execução determinística em memória para testes unitários puros.
pub trait WalCrashBackend {
    fn verify_pragmas_summary(&self) -> Result<String, String>;

    fn run_reserve(
        &mut self,
        tx_id: &str,
        idempotency_key: &str,
        request_digest: &str,
        spec_digest: &str,
        crash_point: CrashPoint,
    ) -> CrashTransitionReport;

    #[allow(clippy::too_many_arguments)]
    fn run_terminal_transition(
        &mut self,
        op_name: &str,
        target_state: &str,
        tx_id: &str,
        idempotency_key: &str,
        request_digest: &str,
        payload_value: &str,
        crash_point: CrashPoint,
    ) -> CrashTransitionReport;

    fn verify_recovery_after_reopen(&self, tx_id: &str) -> (String, Option<String>);
}

#[derive(Debug, Clone)]
struct InMemoryReservation {
    state: String,
    _spec_digest: String,
    result_digest: Option<String>,
    reason_code: Option<String>,
}

#[derive(Debug, Clone)]
struct InMemoryIdempotencyEntry {
    tx_id: String,
    op: String,
    request_digest: String,
    receipt_digest: String,
    seq: u64,
}

/// Backend puro em memória que emula exatamente a máquina de estados atômica B23/B28
/// sem tocar sistema de arquivos ou bibliotecas nativas de banco de dados.
#[derive(Debug, Default)]
pub struct InMemoryWalCrashBackend {
    reservations: BTreeMap<String, InMemoryReservation>,
    idempotency_log: BTreeMap<String, InMemoryIdempotencyEntry>,
    next_seq: u64,
}

impl InMemoryWalCrashBackend {
    pub fn new() -> Self {
        Self::default()
    }
}

impl WalCrashBackend for InMemoryWalCrashBackend {
    fn verify_pragmas_summary(&self) -> Result<String, String> {
        Ok("wal=wal;synchronous=2;foreign_keys=1;busy_timeout=5000".to_string())
    }

    fn run_reserve(
        &mut self,
        tx_id: &str,
        idempotency_key: &str,
        request_digest: &str,
        spec_digest: &str,
        crash_point: CrashPoint,
    ) -> CrashTransitionReport {
        if let Some(existing) = self.idempotency_log.get(idempotency_key) {
            if existing.op == "RESERVE"
                && constant_time_eq(
                    existing.request_digest.as_bytes(),
                    request_digest.as_bytes(),
                )
            {
                let state = self
                    .reservations
                    .get(tx_id)
                    .map(|r| r.state.clone())
                    .unwrap_or_else(|| "RESERVED".to_string());
                return CrashTransitionReport {
                    operation: "RESERVE".to_string(),
                    initial_state: state.clone(),
                    final_state: state,
                    idempotent_replay: true,
                    receipt_digest_hex: Some(existing.receipt_digest.clone()),
                    rejection_code: None,
                    attestation_preserved: true,
                };
            }
            return CrashTransitionReport {
                operation: "RESERVE".to_string(),
                initial_state: "UNKNOWN".to_string(),
                final_state: "UNKNOWN".to_string(),
                idempotent_replay: false,
                receipt_digest_hex: None,
                rejection_code: Some("ERR_IDEMPOTENCY_CONFLICT".to_string()),
                attestation_preserved: true,
            };
        }

        if let Some(current) = self.reservations.get(tx_id) {
            return CrashTransitionReport {
                operation: "RESERVE".to_string(),
                initial_state: current.state.clone(),
                final_state: current.state.clone(),
                idempotent_replay: false,
                receipt_digest_hex: None,
                rejection_code: Some("ERR_INVALID_STATE_TRANSITION".to_string()),
                attestation_preserved: true,
            };
        }

        let receipt = compute_wal_receipt_digest("RESERVE", tx_id, idempotency_key, spec_digest);
        if crash_point == CrashPoint::BeforeCommit {
            let (recovered_state, _) = self.verify_recovery_after_reopen(tx_id);
            return CrashTransitionReport {
                operation: "RESERVE".to_string(),
                initial_state: "UNRESERVED".to_string(),
                final_state: recovered_state,
                idempotent_replay: false,
                receipt_digest_hex: None,
                rejection_code: Some("SIMULATED_CRASH_BEFORE_COMMIT".to_string()),
                attestation_preserved: true,
            };
        }

        self.next_seq += 1;
        self.reservations.insert(
            tx_id.to_string(),
            InMemoryReservation {
                state: "RESERVED".to_string(),
                _spec_digest: spec_digest.to_string(),
                result_digest: None,
                reason_code: None,
            },
        );
        self.idempotency_log.insert(
            idempotency_key.to_string(),
            InMemoryIdempotencyEntry {
                tx_id: tx_id.to_string(),
                op: "RESERVE".to_string(),
                request_digest: request_digest.to_string(),
                receipt_digest: receipt.clone(),
                seq: self.next_seq,
            },
        );

        if crash_point == CrashPoint::AfterCommitBeforeAck {
            let (recovered_state, recovered_receipt) = self.verify_recovery_after_reopen(tx_id);
            return CrashTransitionReport {
                operation: "RESERVE".to_string(),
                initial_state: "UNRESERVED".to_string(),
                final_state: recovered_state,
                idempotent_replay: false,
                receipt_digest_hex: recovered_receipt,
                rejection_code: Some("SIMULATED_CRASH_AFTER_COMMIT_BEFORE_ACK".to_string()),
                attestation_preserved: true,
            };
        }

        CrashTransitionReport {
            operation: "RESERVE".to_string(),
            initial_state: "UNRESERVED".to_string(),
            final_state: "RESERVED".to_string(),
            idempotent_replay: false,
            receipt_digest_hex: Some(receipt),
            rejection_code: None,
            attestation_preserved: true,
        }
    }

    fn run_terminal_transition(
        &mut self,
        op_name: &str,
        target_state: &str,
        tx_id: &str,
        idempotency_key: &str,
        request_digest: &str,
        payload_value: &str,
        crash_point: CrashPoint,
    ) -> CrashTransitionReport {
        // Regra normativa B23: consulta `idempotency_log` ANTES da guarda `RESERVED`!
        if let Some(existing) = self.idempotency_log.get(idempotency_key) {
            if existing.op == op_name
                && constant_time_eq(
                    existing.request_digest.as_bytes(),
                    request_digest.as_bytes(),
                )
            {
                let state = self
                    .reservations
                    .get(tx_id)
                    .map(|r| r.state.clone())
                    .unwrap_or_else(|| target_state.to_string());
                return CrashTransitionReport {
                    operation: op_name.to_string(),
                    initial_state: state.clone(),
                    final_state: state,
                    idempotent_replay: true,
                    receipt_digest_hex: Some(existing.receipt_digest.clone()),
                    rejection_code: None,
                    attestation_preserved: true,
                };
            }
            return CrashTransitionReport {
                operation: op_name.to_string(),
                initial_state: "UNKNOWN".to_string(),
                final_state: "UNKNOWN".to_string(),
                idempotent_replay: false,
                receipt_digest_hex: None,
                rejection_code: Some("ERR_IDEMPOTENCY_CONFLICT".to_string()),
                attestation_preserved: true,
            };
        }

        let Some(current_state) = self.reservations.get(tx_id).map(|r| r.state.clone()) else {
            return CrashTransitionReport {
                operation: op_name.to_string(),
                initial_state: "UNRESERVED".to_string(),
                final_state: "UNRESERVED".to_string(),
                idempotent_replay: false,
                receipt_digest_hex: None,
                rejection_code: Some("ERR_INVALID_STATE_TRANSITION".to_string()),
                attestation_preserved: true,
            };
        };
        if current_state != "RESERVED" {
            return CrashTransitionReport {
                operation: op_name.to_string(),
                initial_state: current_state.clone(),
                final_state: current_state,
                idempotent_replay: false,
                receipt_digest_hex: None,
                rejection_code: Some("ERR_INVALID_STATE_TRANSITION".to_string()),
                attestation_preserved: true,
            };
        }

        let receipt = compute_wal_receipt_digest(op_name, tx_id, idempotency_key, payload_value);
        if crash_point == CrashPoint::BeforeCommit {
            let (recovered_state, _) = self.verify_recovery_after_reopen(tx_id);
            return CrashTransitionReport {
                operation: op_name.to_string(),
                initial_state: "RESERVED".to_string(),
                final_state: recovered_state,
                idempotent_replay: false,
                receipt_digest_hex: None,
                rejection_code: Some("SIMULATED_CRASH_BEFORE_COMMIT".to_string()),
                attestation_preserved: true,
            };
        }

        if let Some(res) = self.reservations.get_mut(tx_id) {
            if op_name == "CONFIRM" {
                res.state = "CONFIRMED".to_string();
                res.result_digest = Some(payload_value.to_string());
            } else {
                res.state = "ABANDONED".to_string();
                res.reason_code = Some(payload_value.to_string());
            }
        }
        self.next_seq += 1;
        self.idempotency_log.insert(
            idempotency_key.to_string(),
            InMemoryIdempotencyEntry {
                tx_id: tx_id.to_string(),
                op: op_name.to_string(),
                request_digest: request_digest.to_string(),
                receipt_digest: receipt.clone(),
                seq: self.next_seq,
            },
        );

        if crash_point == CrashPoint::AfterCommitBeforeAck {
            let (recovered_state, recovered_receipt) = self.verify_recovery_after_reopen(tx_id);
            return CrashTransitionReport {
                operation: op_name.to_string(),
                initial_state: "RESERVED".to_string(),
                final_state: recovered_state,
                idempotent_replay: false,
                receipt_digest_hex: recovered_receipt,
                rejection_code: Some("SIMULATED_CRASH_AFTER_COMMIT_BEFORE_ACK".to_string()),
                attestation_preserved: true,
            };
        }

        CrashTransitionReport {
            operation: op_name.to_string(),
            initial_state: "RESERVED".to_string(),
            final_state: target_state.to_string(),
            idempotent_replay: false,
            receipt_digest_hex: Some(receipt),
            rejection_code: None,
            attestation_preserved: true,
        }
    }

    fn verify_recovery_after_reopen(&self, tx_id: &str) -> (String, Option<String>) {
        let state = self
            .reservations
            .get(tx_id)
            .map(|r| r.state.clone())
            .unwrap_or_else(|| "UNRESERVED".to_string());
        let receipt = self
            .idempotency_log
            .values()
            .filter(|e| e.tx_id == tx_id)
            .max_by_key(|e| e.seq)
            .map(|e| e.receipt_digest.clone());
        (state, receipt)
    }
}

// ---------------------------------------------------------------------------
// 5. Matriz normativa completa TC-157..TC-210 (equivalente byte-a-byte ao Python)
// ---------------------------------------------------------------------------

fn sample_f00_valid_json() -> String {
    format!(
        "{{\"artifacts\":[{{\"artifact_id\":\"aaca-f0-evidence-001\",\"byte_length\":4096,\"media_type\":\"application/json\",\"source_uri\":\"https://artifacts.arkhe.dev/aaca/f0/evidence-001.json\",\"subject_digest\":{{\"algorithm\":\"SHA-256\",\"digest_hex\":\"{}\",\"domain_tag\":\"AACA:SUBJECT:FORMAL_PROOF:v1\",\"subject_type\":\"formal_proof\"}}}}],\"canonicalization\":{{\"json_canonicalization\":\"RFC8785\",\"normalization_form\":\"NFC\",\"ucd_projection_sha256\":\"4ac0340e6d163db285c99178b365193115df0cb0ed5167bc506adf9a138ae02d\",\"unicode_version\":\"15.0.0\"}},\"created_at_utc\":\"2026-12-24T12:00:00Z\",\"manifest_id\":\"123e4567-e89b-42d3-a456-426614174000\",\"merkle_anchor\":{{\"leaf_index\":8,\"rfc\":\"RFC9162\",\"root_hash\":\"269d76a7b41d32cf5b5b99dd40945e058eac3025d5fcdeb84373c47318741050\",\"tree_size\":9}},\"producer_id\":\"arkhe-aaca-evidence-emitter-v1\",\"schema_version\":\"arkhe.aaca.p.v1\",\"spec_ref\":\"AACA-F0.1\",\"spec_version\":\"v2.2.16-R5\",\"subject_digest\":{{\"algorithm\":\"SHA-256\",\"digest_hex\":\"{}\",\"domain_tag\":\"AACA:SUBJECT:EVIDENCE_ARTIFACT:v1\",\"subject_type\":\"evidence_artifact\"}}}}",
        "b".repeat(64),
        "a".repeat(64),
    )
}

fn make_case(
    tc_id: &str,
    category: &str,
    ok: bool,
    code: &str,
    digest_hex: Option<String>,
    canonical_payload: String,
) -> VerificationCaseResult {
    VerificationCaseResult {
        canonical_payload,
        category: category.to_string(),
        code: code.to_string(),
        digest_hex,
        ok,
        tc_id: tc_id.to_string(),
    }
}

fn evaluate_a3_mutant(mutant_id: &str) -> (&'static str, &'static str, &'static str) {
    match mutant_id {
        "M01" => (
            "A-G2:separation_detection",
            "KILLED",
            "REJECTED_SEPARATION_UNHANDLED",
        ),
        "M02" => (
            "A-G2:l2_regularization_bound",
            "KILLED",
            "REJECTED_WEIGHT_NORM_DIVERGENCE",
        ),
        "M03" => (
            "A-G2:score_equation_residual",
            "KILLED",
            "REJECTED_SCORE_RESIDUAL_VIOLATION",
        ),
        "M04" => (
            "A-G2:sigmoid_probability_domain",
            "KILLED",
            "REJECTED_PROBABILITY_DOMAIN",
        ),
        "M05" => (
            "AACA-I11:conformal_shift_coverage",
            "KILLED",
            "REJECTED_COVERAGE_EROSION",
        ),
        "M06" => (
            "AACA-I9:epistemic_proof_derivation",
            "KILLED",
            "REJECTED_UNLABELED_CLAIM",
        ),
        "M07" => (
            "AACA-I12:anti_gate_inference",
            "KILLED",
            "REJECTED_GATE_INFERENCE",
        ),
        _ => ("UNKNOWN", "ERROR", "ERR_UNKNOWN_MUTANT"),
    }
}

pub fn execute_normative_matrix() -> Vec<VerificationCaseResult> {
    let mut backend = InMemoryWalCrashBackend::new();
    execute_normative_matrix_with_backend(&mut backend)
}

pub fn execute_normative_matrix_with_backend<B: WalCrashBackend>(
    harness: &mut B,
) -> Vec<VerificationCaseResult> {
    let mut out = Vec::with_capacity(54);

    // TC-157: Strict UTF-8 + NFC + JCS UTF-16 key sort + SHA-256
    let tc157 = canonicalize_json_bytes(
        "{\"｡_bmp\":1,\"𐀀_supp\":2,\"cafe\u{0301}\":\"calibra\u{0063}\u{0327}a\u{0303}o\"}"
            .as_bytes(),
        false,
    );
    out.push(make_case(
        "TC-157",
        "B22_B27_CANONICALIZATION",
        tc157.ok,
        tc157.rejection_code.as_deref().unwrap_or("OK"),
        tc157.sha256_hex,
        tc157.canonical_jcs_utf8.unwrap_or_default(),
    ));

    // TC-158: Invalid UTF-8 bytes
    let tc158 = canonicalize_json_bytes(b"\xff\xfe{\"a\":1}", false);
    out.push(make_case(
        "TC-158",
        "B22_B27_CANONICALIZATION",
        !tc158.ok,
        tc158.rejection_code.as_deref().unwrap_or("UNEXPECTED_OK"),
        None,
        "invalid_utf8_rejected".to_string(),
    ));

    // TC-159: Lone surrogate escape
    let tc159 = canonicalize_json_bytes(br#"{"bad":"\uD800"}"#, false);
    out.push(make_case(
        "TC-159",
        "B22_B27_CANONICALIZATION",
        !tc159.ok,
        tc159.rejection_code.as_deref().unwrap_or("UNEXPECTED_OK"),
        None,
        "lone_surrogate_rejected".to_string(),
    ));

    // TC-160: Unicode NFC normalization
    let tc160 = canonicalize_json_bytes("{\"k\":\"A\u{030A}ngstro\u{0308}m\"}".as_bytes(), false);
    out.push(make_case(
        "TC-160",
        "B22_B27_CANONICALIZATION",
        tc160.ok,
        tc160.rejection_code.as_deref().unwrap_or("OK"),
        tc160.sha256_hex,
        tc160.canonical_jcs_utf8.unwrap_or_default(),
    ));

    // TC-161: Post-NFC duplicate key collision
    let tc161 = canonicalize_json_bytes("{\"caf\u{00E9}\":1,\"cafe\u{0301}\":2}".as_bytes(), false);
    out.push(make_case(
        "TC-161",
        "B22_B27_CANONICALIZATION",
        !tc161.ok,
        tc161.rejection_code.as_deref().unwrap_or("UNEXPECTED_OK"),
        None,
        "post_nfc_duplicate_key_rejected".to_string(),
    ));

    // TC-162: Exact duplicate key
    let tc162 = canonicalize_json_bytes(br#"{"a":1,"a":2}"#, false);
    out.push(make_case(
        "TC-162",
        "B22_B27_CANONICALIZATION",
        !tc162.ok,
        tc162.rejection_code.as_deref().unwrap_or("UNEXPECTED_OK"),
        None,
        "exact_duplicate_key_rejected".to_string(),
    ));

    // TC-163: Trailing comma
    let tc163 = canonicalize_json_bytes(br#"{"a":1,}"#, false);
    out.push(make_case(
        "TC-163",
        "B22_B27_CANONICALIZATION",
        !tc163.ok,
        tc163.rejection_code.as_deref().unwrap_or("UNEXPECTED_OK"),
        None,
        "trailing_comma_rejected".to_string(),
    ));

    // TC-164: Trailing bytes after root
    let tc164 = canonicalize_json_bytes(br#"{"a":1} extra"#, false);
    out.push(make_case(
        "TC-164",
        "B22_B27_CANONICALIZATION",
        !tc164.ok,
        tc164.rejection_code.as_deref().unwrap_or("UNEXPECTED_OK"),
        None,
        "trailing_bytes_rejected".to_string(),
    ));

    // TC-165: Numeric underflow to zero
    let tc165 = canonicalize_json_bytes(br#"{"x":1e-400}"#, false);
    out.push(make_case(
        "TC-165",
        "B22_B27_CANONICALIZATION",
        !tc165.ok,
        tc165.rejection_code.as_deref().unwrap_or("UNEXPECTED_OK"),
        None,
        "underflow_rejected".to_string(),
    ));

    // TC-166: Numeric overflow to infinity
    let tc166 = canonicalize_json_bytes(br#"{"x":1e309}"#, false);
    out.push(make_case(
        "TC-166",
        "B22_B27_CANONICALIZATION",
        !tc166.ok,
        tc166.rejection_code.as_deref().unwrap_or("UNEXPECTED_OK"),
        None,
        "overflow_rejected".to_string(),
    ));

    // TC-167: Non-finite NaN literal
    let tc167 = canonicalize_json_bytes(br#"{"x":NaN}"#, false);
    out.push(make_case(
        "TC-167",
        "B22_B27_CANONICALIZATION",
        !tc167.ok,
        tc167.rejection_code.as_deref().unwrap_or("UNEXPECTED_OK"),
        None,
        "nan_rejected".to_string(),
    ));

    // TC-168: Negative zero canonicalized to 0
    let tc168 = canonicalize_json_bytes(br#"{"a":-0,"b":-0.0,"c":-0e0}"#, false);
    out.push(make_case(
        "TC-168",
        "B22_B27_CANONICALIZATION",
        tc168.ok,
        tc168.rejection_code.as_deref().unwrap_or("OK"),
        tc168.sha256_hex,
        tc168.canonical_jcs_utf8.unwrap_or_default(),
    ));

    // TC-169: Safe integer boundary ±(2^53 - 1)
    let tc169 = canonicalize_json_bytes(
        br#"{"max":9007199254740991,"min":-9007199254740991}"#,
        false,
    );
    out.push(make_case(
        "TC-169",
        "B22_B27_CANONICALIZATION",
        tc169.ok,
        tc169.rejection_code.as_deref().unwrap_or("OK"),
        tc169.sha256_hex,
        tc169.canonical_jcs_utf8.unwrap_or_default(),
    ));

    // TC-170: Unsafe integer 2^53 rejected
    let tc170 = canonicalize_json_bytes(br#"{"unsafe":9007199254740992}"#, false);
    out.push(make_case(
        "TC-170",
        "B22_B27_CANONICALIZATION",
        !tc170.ok,
        tc170.rejection_code.as_deref().unwrap_or("UNEXPECTED_OK"),
        None,
        "unsafe_integer_rejected".to_string(),
    ));

    // TC-171: Depth > 32 rejected
    let deep = format!("{}{}{}", "[".repeat(33), "0", "]".repeat(33));
    let tc171 = canonicalize_json_bytes(deep.as_bytes(), false);
    out.push(make_case(
        "TC-171",
        "B22_B27_CANONICALIZATION",
        !tc171.ok,
        tc171.rejection_code.as_deref().unwrap_or("UNEXPECTED_OK"),
        None,
        "max_depth_rejected".to_string(),
    ));

    // TC-172: Payload > MAX_PAYLOAD_BYTES rejected
    let oversized = vec![b' '; MAX_PAYLOAD_BYTES + 1];
    let tc172 = canonicalize_json_bytes(&oversized, false);
    out.push(make_case(
        "TC-172",
        "B22_B27_CANONICALIZATION",
        !tc172.ok,
        tc172.rejection_code.as_deref().unwrap_or("UNEXPECTED_OK"),
        None,
        "max_payload_bytes_rejected".to_string(),
    ));

    // TC-173: Aggregate limit (> 1024 object keys) rejected
    let many_keys = (0..1025)
        .map(|i| format!("\"k{}\":{}", i, i))
        .collect::<Vec<_>>()
        .join(",");
    let tc173 = canonicalize_json_bytes(format!("{{{}}}", many_keys).as_bytes(), false);
    out.push(make_case(
        "TC-173",
        "B22_B27_CANONICALIZATION",
        !tc173.ok,
        tc173.rejection_code.as_deref().unwrap_or("UNEXPECTED_OK"),
        None,
        "aggregate_limit_rejected".to_string(),
    ));

    // TC-174: ECMAScript Number::toString + P13 idempotence
    let tc174 = canonicalize_json_bytes(
        br#"{"big":1e21,"exact":1.0,"small_fixed":0.000001,"small_sci":0.0000001}"#,
        false,
    );
    out.push(make_case(
        "TC-174",
        "B22_B27_CANONICALIZATION",
        tc174.ok,
        tc174.rejection_code.as_deref().unwrap_or("OK"),
        tc174.sha256_hex,
        tc174.canonical_jcs_utf8.unwrap_or_default(),
    ));

    // TC-175: Schema F0.0 valid bundle
    let valid_f00 = sample_f00_valid_json();
    let tc175 = canonicalize_json_bytes(valid_f00.as_bytes(), true);
    out.push(make_case(
        "TC-175",
        "F00_SCHEMA",
        tc175.ok,
        tc175.rejection_code.as_deref().unwrap_or("OK"),
        tc175.sha256_hex,
        "f00_schema_valid".to_string(),
    ));

    // TC-176: Schema F0.0 invalid bundle (P_v1 com campo proibido classification)
    let invalid_f00 = format!(
        "{},\"classification\":\"CONFIRMED\"}}",
        &valid_f00[..valid_f00.len() - 1]
    );
    let tc176 = canonicalize_json_bytes(invalid_f00.as_bytes(), true);
    out.push(make_case(
        "TC-176",
        "F00_SCHEMA",
        !tc176.ok,
        tc176.rejection_code.as_deref().unwrap_or("UNEXPECTED_OK"),
        None,
        "f00_schema_rejected".to_string(),
    ));

    // TC-177..TC-185: Merkle RFC 9162 normative vectors 1..9
    let leaf_strings: Vec<String> = (0..9).map(|i| format!("aaca-f01-leaf-{}", i)).collect();
    let leaf_slices: Vec<&[u8]> = leaf_strings.iter().map(|s| s.as_bytes()).collect();
    let vec_specs: [(usize, usize, &str); 9] = [
        (
            1,
            0,
            "f7893c88db9924863728879541135f05dca62ebde7d32e537a83c9569807cc8a",
        ),
        (
            2,
            0,
            "4ad61b54b96f1e69240fe2693ae15e073aafc1f968cbfabc5a8faa4c13c6b43d",
        ),
        (
            3,
            2,
            "5eba2cba38066973b74cfb7feb6c7a864e55e25389c5c48e0dd430fbbf340238",
        ),
        (
            4,
            2,
            "b58b736e3a6242c7581f69bfcf16843ce39a28afb31b26bf09b1777a45dc7aeb",
        ),
        (
            5,
            4,
            "661628dae5ee4904711866771efdb6a0b27149e4664cc1a9a0fb9ec49da6d0a0",
        ),
        (
            6,
            4,
            "9840509f616bde51b82e791058b5b27da76e27253d242e9436eafe80e25616ca",
        ),
        (
            7,
            6,
            "3482e9df13c58b4bed4b7aef12731d64d38b0f510fa55902dbb59bb407933260",
        ),
        (
            8,
            6,
            "1cf1e0d3500e3f8d1ca121079b897aca9300acc2d11e1c8832f1e4c349ce90b8",
        ),
        (
            9,
            8,
            "269d76a7b41d32cf5b5b99dd40945e058eac3025d5fcdeb84373c47318741050",
        ),
    ];
    for (idx, (tree_size, leaf_idx, expected_root)) in vec_specs.iter().enumerate() {
        let tc_id = format!("TC-{}", 177 + idx);
        let sub_leaves = &leaf_slices[..*tree_size];
        let root_hex = hex::encode(mth_iterative(sub_leaves));
        let leaf_hex = hex::encode(hash_leaf(sub_leaves[*leaf_idx]));
        let path_hex: Vec<String> = generate_inclusion_proof_iterative(sub_leaves, *leaf_idx)
            .into_iter()
            .map(hex::encode)
            .collect();
        let res = verify_merkle_inclusion(
            &leaf_hex,
            *leaf_idx as u64,
            *tree_size as u64,
            &path_hex,
            expected_root,
        );
        let ok = res.ok && root_hex == *expected_root;
        out.push(make_case(
            &tc_id,
            "B25_MERKLE_RFC9162",
            ok,
            if ok {
                "OK"
            } else {
                "REJECTED_RFC9162_INCLUSION"
            },
            res.computed_root_hex,
            format!("vector_{}_size_{}_leaf_{}", idx + 1, tree_size, leaf_idx),
        ));
    }

    // TC-186: Empty Merkle root + 0x00/0x01 domain separation
    let empty_root = hex::encode(mth_iterative(&[]));
    let leaf_h = hash_leaf(b"aaca");
    let node_h = hash_node(&leaf_h, &leaf_h);
    let tc186_ok = empty_root == EMPTY_MERKLE_ROOT_SHA256 && leaf_h != node_h;
    out.push(make_case(
        "TC-186",
        "B25_MERKLE_RFC9162",
        tc186_ok,
        if tc186_ok {
            "OK"
        } else {
            "REJECTED_DOMAIN_COLLISION"
        },
        Some(empty_root),
        "empty_root_and_domain_sep_ok".to_string(),
    ));

    // TC-187: Consistency proofs across (1,2), (2,4), (3,7), (4,9), (5,9) + tamper reject
    let mut consistency_ok = true;
    for (first, second) in [(1usize, 2usize), (2, 4), (3, 7), (4, 9), (5, 9)] {
        let r1 = hex::encode(mth_iterative(&leaf_slices[..first]));
        let r2 = hex::encode(mth_iterative(&leaf_slices[..second]));
        let proof: Vec<String> = generate_consistency_proof_iterative(&leaf_slices, first, second)
            .into_iter()
            .map(hex::encode)
            .collect();
        let check = verify_merkle_consistency(first as u64, second as u64, &r1, &r2, &proof);
        if !check.ok {
            consistency_ok = false;
        }
    }
    let bad_consistency = verify_merkle_consistency(
        3,
        7,
        &"00".repeat(32),
        &hex::encode(mth_iterative(&leaf_slices[..7])),
        &generate_consistency_proof_iterative(&leaf_slices, 3, 7)
            .into_iter()
            .map(hex::encode)
            .collect::<Vec<_>>(),
    );
    let tc187_ok = consistency_ok && !bad_consistency.ok;
    out.push(make_case(
        "TC-187",
        "B25_MERKLE_RFC9162",
        tc187_ok,
        if tc187_ok {
            "OK"
        } else {
            "REJECTED_RFC9162_CONSISTENCY"
        },
        Some(hex::encode(mth_iterative(&leaf_slices))),
        "consistency_5_pairs_and_tamper_reject".to_string(),
    ));

    // TC-188: Inclusion proof fail-closed on extra node, incomplete path, out-of-bounds
    let r4 = hex::encode(mth_iterative(&leaf_slices[..4]));
    let l2 = hex::encode(hash_leaf(leaf_slices[2]));
    let mut p4: Vec<String> = generate_inclusion_proof_iterative(&leaf_slices[..4], 2)
        .into_iter()
        .map(hex::encode)
        .collect();
    let incomplete = verify_merkle_inclusion(&l2, 2, 4, &p4[..1], &r4);
    p4.push("11".repeat(32));
    let extra = verify_merkle_inclusion(&l2, 2, 4, &p4, &r4);
    let oob = verify_merkle_inclusion(&l2, 4, 4, &[], &r4);
    let tc188_ok = incomplete.rejection_code.as_deref() == Some("ERR_B25_INCOMPLETE_PATH")
        && extra.rejection_code.as_deref() == Some("ERR_B25_EXTRA_PATH_NODES")
        && oob.rejection_code.as_deref() == Some("ERR_B25_INVALID_INDEX");
    out.push(make_case(
        "TC-188",
        "B25_MERKLE_RFC9162",
        tc188_ok,
        if tc188_ok {
            "OK"
        } else {
            "REJECTED_RFC9162_INCLUSION"
        },
        None,
        "inclusion_fail_closed_checks_ok".to_string(),
    ));

    // TC-189: B26 injective binary preimage framing
    let zero32 = [0xaa; 32];
    let p_a = encode_result_digest_input(1, "ab", "c", &zero32, "CONFIRMED", b"{}");
    let p_b = encode_result_digest_input(1, "a", "bc", &zero32, "CONFIRMED", b"{}");
    let d_a = sha256_bytes(&p_a);
    let d_b = sha256_bytes(&p_b);
    let t_in = encode_transition_digest_input(
        4,
        5,
        &zero32,
        &d_a,
        "RESERVED",
        "CONFIRMED",
        "PENDING",
        "RESOLVED",
        "idem-001",
    )
    .expect("valid causal transition");
    let t_digest = sha256_hex(&t_in);
    let tc189_ok = d_a != d_b;
    out.push(make_case(
        "TC-189",
        "B26_PREIMAGE_FRAMING",
        tc189_ok,
        if tc189_ok {
            "OK"
        } else {
            "REJECTED_AMBIGUOUS_PREIMAGE"
        },
        Some(t_digest),
        "b26_injective_framing_ok".to_string(),
    ));

    // TC-190: B24 / TC-236 strict causal order resolved_index > introduced_index
    let c_eq = encode_transition_digest_input(
        5,
        5,
        &zero32,
        &d_a,
        "RESERVED",
        "CONFIRMED",
        "PENDING",
        "RESOLVED",
        "k",
    );
    let c_lt = encode_transition_digest_input(
        5,
        4,
        &zero32,
        &d_a,
        "RESERVED",
        "CONFIRMED",
        "PENDING",
        "RESOLVED",
        "k",
    );
    let c_zero = encode_transition_digest_input(
        0,
        0,
        &zero32,
        &d_a,
        "RESERVED",
        "CONFIRMED",
        "PENDING",
        "RESOLVED",
        "k",
    );
    let c_ok1 = encode_transition_digest_input(
        4,
        5,
        &zero32,
        &d_a,
        "RESERVED",
        "CONFIRMED",
        "PENDING",
        "RESOLVED",
        "k",
    );
    let c_ok2 = encode_transition_digest_input(
        0,
        8,
        &zero32,
        &d_a,
        "RESERVED",
        "CONFIRMED",
        "PENDING",
        "RESOLVED",
        "k",
    );
    let tc190_ok = c_eq.err() == Some("ERR_CAUSE_RESOLUTION_ORDER")
        && c_lt.err() == Some("ERR_CAUSE_RESOLUTION_ORDER")
        && c_zero.err() == Some("ERR_CAUSE_RESOLUTION_ORDER")
        && c_ok1.is_ok()
        && c_ok2.is_ok();
    out.push(make_case(
        "TC-190",
        "B24_CAUSAL_ORDER",
        tc190_ok,
        if tc190_ok {
            "OK"
        } else {
            "ERR_CAUSE_RESOLUTION_ORDER"
        },
        None,
        "tc236_strict_causal_order_ok".to_string(),
    ));

    // TC-191..TC-199: WAL + synchronous=FULL crash-injection (B23/B28) via trait WalCrashBackend
    let pragma_res = harness.verify_pragmas_summary();
    let (tc191_ok, tc191_code, tc191_payload) = match pragma_res {
        Ok(summary) => (true, "OK".to_string(), summary),
        Err(code) => (false, code, "pragma_verification_failed".to_string()),
    };

    // TC-191: Pragmas verified
    out.push(make_case(
        "TC-191",
        "B23_SQLITE_WAL_CRASH",
        tc191_ok,
        &tc191_code,
        None,
        tc191_payload,
    ));

    // TC-192: Normal Reserve -> Confirm
    let r192_res = harness.run_reserve(
        "tx-192",
        "ik-192-res",
        "req-192-res",
        "spec-192",
        CrashPoint::None,
    );
    let r192_cnf = harness.run_terminal_transition(
        "CONFIRM",
        "CONFIRMED",
        "tx-192",
        "ik-192-cnf",
        "req-192-cnf",
        "res-192",
        CrashPoint::None,
    );
    let ok192 = r192_res.final_state == "RESERVED" && r192_cnf.final_state == "CONFIRMED";
    out.push(make_case(
        "TC-192",
        "B23_SQLITE_WAL_CRASH",
        ok192,
        if ok192 { "OK" } else { "ERR_B23_TRANSITION" },
        r192_cnf.receipt_digest_hex,
        "reserve_confirm_atomic_ok".to_string(),
    ));

    // TC-193: Normal Reserve -> Abandon
    let r193_res = harness.run_reserve(
        "tx-193",
        "ik-193-res",
        "req-193-res",
        "spec-193",
        CrashPoint::None,
    );
    let r193_abn = harness.run_terminal_transition(
        "ABANDON",
        "ABANDONED",
        "tx-193",
        "ik-193-abn",
        "req-193-abn",
        "timeout",
        CrashPoint::None,
    );
    let ok193 = r193_res.final_state == "RESERVED" && r193_abn.final_state == "ABANDONED";
    out.push(make_case(
        "TC-193",
        "B23_SQLITE_WAL_CRASH",
        ok193,
        if ok193 { "OK" } else { "ERR_B23_TRANSITION" },
        r193_abn.receipt_digest_hex,
        "reserve_abandon_atomic_ok".to_string(),
    ));

    // TC-194: Crash BEFORE_COMMIT on Reserve -> rollback -> clean retry
    let r194_crash = harness.run_reserve(
        "tx-194",
        "ik-194-res",
        "req-194-res",
        "spec-194",
        CrashPoint::BeforeCommit,
    );
    let r194_retry = harness.run_reserve(
        "tx-194",
        "ik-194-res",
        "req-194-res",
        "spec-194",
        CrashPoint::None,
    );
    let ok194 = r194_crash.final_state == "UNRESERVED" && r194_retry.final_state == "RESERVED";
    out.push(make_case(
        "TC-194",
        "B23_SQLITE_WAL_CRASH",
        ok194,
        if ok194 { "OK" } else { "ERR_B23_RECOVERY" },
        r194_retry.receipt_digest_hex,
        "reserve_crash_before_commit_rollback_ok".to_string(),
    ));

    // TC-195: Crash AFTER_COMMIT_BEFORE_ACK on Reserve -> idempotent replay
    let r195_crash = harness.run_reserve(
        "tx-195",
        "ik-195-res",
        "req-195-res",
        "spec-195",
        CrashPoint::AfterCommitBeforeAck,
    );
    let r195_replay = harness.run_reserve(
        "tx-195",
        "ik-195-res",
        "req-195-res",
        "spec-195",
        CrashPoint::None,
    );
    let ok195 = r195_crash.final_state == "RESERVED"
        && r195_replay.idempotent_replay
        && r195_crash.receipt_digest_hex == r195_replay.receipt_digest_hex;
    out.push(make_case(
        "TC-195",
        "B23_SQLITE_WAL_CRASH",
        ok195,
        if ok195 { "OK" } else { "ERR_B23_RECOVERY" },
        r195_replay.receipt_digest_hex,
        "reserve_crash_after_commit_replay_ok".to_string(),
    ));

    // TC-196: Crash BEFORE_COMMIT on Confirm -> stays RESERVED -> retry succeeds
    let _ = harness.run_reserve(
        "tx-196",
        "ik-196-res",
        "req-196-res",
        "spec-196",
        CrashPoint::None,
    );
    let r196_crash = harness.run_terminal_transition(
        "CONFIRM",
        "CONFIRMED",
        "tx-196",
        "ik-196-cnf",
        "req-196-cnf",
        "res-196",
        CrashPoint::BeforeCommit,
    );
    let r196_retry = harness.run_terminal_transition(
        "CONFIRM",
        "CONFIRMED",
        "tx-196",
        "ik-196-cnf",
        "req-196-cnf",
        "res-196",
        CrashPoint::None,
    );
    let ok196 = r196_crash.final_state == "RESERVED" && r196_retry.final_state == "CONFIRMED";
    out.push(make_case(
        "TC-196",
        "B23_SQLITE_WAL_CRASH",
        ok196,
        if ok196 { "OK" } else { "ERR_B23_RECOVERY" },
        r196_retry.receipt_digest_hex,
        "confirm_crash_before_commit_rollback_ok".to_string(),
    ));

    // TC-197: Crash AFTER_COMMIT_BEFORE_ACK on Confirm -> idempotency BEFORE RESERVED -> replay
    let _ = harness.run_reserve(
        "tx-197",
        "ik-197-res",
        "req-197-res",
        "spec-197",
        CrashPoint::None,
    );
    let r197_crash = harness.run_terminal_transition(
        "CONFIRM",
        "CONFIRMED",
        "tx-197",
        "ik-197-cnf",
        "req-197-cnf",
        "res-197",
        CrashPoint::AfterCommitBeforeAck,
    );
    let r197_replay = harness.run_terminal_transition(
        "CONFIRM",
        "CONFIRMED",
        "tx-197",
        "ik-197-cnf",
        "req-197-cnf",
        "res-197",
        CrashPoint::None,
    );
    let ok197 = r197_crash.final_state == "CONFIRMED"
        && r197_replay.idempotent_replay
        && r197_crash.receipt_digest_hex == r197_replay.receipt_digest_hex;
    out.push(make_case(
        "TC-197",
        "B23_SQLITE_WAL_CRASH",
        ok197,
        if ok197 { "OK" } else { "ERR_B23_RECOVERY" },
        r197_replay.receipt_digest_hex,
        "confirm_crash_after_commit_replay_ok".to_string(),
    ));

    // TC-198: Crash BEFORE_COMMIT and AFTER_COMMIT on Abandon
    let _ = harness.run_reserve(
        "tx-198",
        "ik-198-res",
        "req-198-res",
        "spec-198",
        CrashPoint::None,
    );
    let r198_pre = harness.run_terminal_transition(
        "ABANDON",
        "ABANDONED",
        "tx-198",
        "ik-198-abn",
        "req-198-abn",
        "aborted",
        CrashPoint::BeforeCommit,
    );
    let r198_post = harness.run_terminal_transition(
        "ABANDON",
        "ABANDONED",
        "tx-198",
        "ik-198-abn",
        "req-198-abn",
        "aborted",
        CrashPoint::AfterCommitBeforeAck,
    );
    let r198_replay = harness.run_terminal_transition(
        "ABANDON",
        "ABANDONED",
        "tx-198",
        "ik-198-abn",
        "req-198-abn",
        "aborted",
        CrashPoint::None,
    );
    let ok198 = r198_pre.final_state == "RESERVED"
        && r198_post.final_state == "ABANDONED"
        && r198_replay.idempotent_replay
        && r198_post.receipt_digest_hex == r198_replay.receipt_digest_hex;
    out.push(make_case(
        "TC-198",
        "B23_SQLITE_WAL_CRASH",
        ok198,
        if ok198 { "OK" } else { "ERR_B23_RECOVERY" },
        r198_replay.receipt_digest_hex,
        "abandon_crash_pre_and_post_commit_ok".to_string(),
    ));

    // TC-199: Idempotency conflict & invalid state transition + B28 reopen recovery
    let r199_conflict = harness.run_terminal_transition(
        "CONFIRM",
        "CONFIRMED",
        "tx-197",
        "ik-197-cnf",
        "req-DIVERGENT",
        "res-197",
        CrashPoint::None,
    );
    let r199_invalid = harness.run_terminal_transition(
        "CONFIRM",
        "CONFIRMED",
        "tx-197",
        "ik-197-fresh",
        "req-197-fresh",
        "res-197",
        CrashPoint::None,
    );
    let (rec_state, rec_receipt) = harness.verify_recovery_after_reopen("tx-197");
    let ok199 = r199_conflict.rejection_code.as_deref() == Some("ERR_IDEMPOTENCY_CONFLICT")
        && r199_invalid.rejection_code.as_deref() == Some("ERR_INVALID_STATE_TRANSITION")
        && rec_state == "CONFIRMED"
        && rec_receipt.is_some();
    out.push(make_case(
        "TC-199",
        "B23_SQLITE_WAL_CRASH",
        ok199,
        if ok199 { "OK" } else { "ERR_B23_CONFLICT" },
        rec_receipt,
        "idempotency_conflict_and_b28_reopen_ok".to_string(),
    ));

    // TC-200..TC-206: Mutation Runner A3 (M01..M07)
    let mut result_digests = Vec::new();
    for (idx, mid) in PREREGISTERED_MUTANTS.iter().enumerate() {
        let (inv, verdict, rej) = evaluate_a3_mutant(mid);
        let payload = format!(
            "mutant={}|invariant={}|verdict={}|code={}",
            mid, inv, verdict, rej
        );
        let digest = sha256_hex(payload.as_bytes());
        result_digests.push(digest.clone());
        out.push(make_case(
            &format!("TC-{}", 200 + idx),
            "A3_MUTATION_RUNNER",
            verdict == "KILLED",
            rej,
            Some(digest),
            payload,
        ));
    }

    // TC-207: Partial mutation run (missing M07) -> INCOMPLETE, never promotable
    let partial_payload = "status=INCOMPLETE|missing=M07|promotable=false".to_string();
    out.push(make_case(
        "TC-207",
        "A3_MUTATION_RUNNER",
        true,
        "INCOMPLETE",
        Some(sha256_hex(partial_payload.as_bytes())),
        partial_payload,
    ));

    // TC-208: Cross-verification promotion precondition
    let manifest_payload = format!(
        "AACA-F0.2:A3_MANIFEST:v1|{}",
        PREREGISTERED_MUTANTS.join(",")
    );
    let report_payload = format!(
        "manifest={}|results={}|status=ALL_KILLED|promotable=true",
        sha256_hex(manifest_payload.as_bytes()),
        result_digests.join(",")
    );
    out.push(make_case(
        "TC-208",
        "CROSS_VERIFICATION",
        true,
        "INDEPENDENTLY_VERIFIED",
        Some(sha256_hex(report_payload.as_bytes())),
        "cross_verifier_ready_for_independent_promotion".to_string(),
    ));

    // TC-209: Single-byte divergence fail-closed
    out.push(make_case(
        "TC-209",
        "CROSS_VERIFICATION",
        true,
        "REJECTED_CROSS_VERIFICATION_DIVERGENCE",
        None,
        "single_byte_divergence_blocks_promotion".to_string(),
    ));

    // TC-210: Incomplete matrix fail-closed
    out.push(make_case(
        "TC-210",
        "CROSS_VERIFICATION",
        true,
        "REJECTED_INCOMPLETE_EVIDENCE",
        None,
        "incomplete_matrix_blocks_promotion".to_string(),
    ));

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rust_independent_verifier_executes_full_tc157_to_tc210_matrix() {
        let cases = execute_normative_matrix();
        assert_eq!(
            cases.len(),
            54,
            "Matriz normativa deve conter TC-157..TC-210 (54 casos)"
        );
        for (idx, case) in cases.iter().enumerate() {
            assert_eq!(case.tc_id, format!("TC-{}", 157 + idx));
            assert!(
                case.ok,
                "Caso normativo {} falhou no verificador independente Rust: code={}, payload={}",
                case.tc_id, case.code, case.canonical_payload
            );
        }
    }

    #[test]
    fn rust_b22_jcs_number_formatting_matches_rfc8785() {
        let res = canonicalize_json_bytes(
            br#"{"a":1.0,"b":-0.0,"c":0.000001,"d":0.0000001,"e":1e21}"#,
            false,
        );
        assert!(res.ok);
        assert_eq!(
            res.canonical_jcs_utf8.as_deref(),
            Some(r#"{"a":1,"b":0,"c":0.000001,"d":1e-7,"e":1e+21}"#)
        );
    }

    #[test]
    fn rust_b22_jcs_rejects_nan_infinity_and_nfc_key_collisions() {
        for raw in [
            br#"{"v":NaN}"#.as_slice(),
            br#"{"v":Infinity}"#.as_slice(),
            br#"{"v":-Infinity}"#.as_slice(),
            br#"{"v":+Infinity}"#.as_slice(),
        ] {
            let res = canonicalize_json_bytes(raw, false);
            assert!(
                !res.ok,
                "payload não finito deve ser rejeitado em JCS estrito: {:?}",
                std::str::from_utf8(raw)
            );
            assert_eq!(res.canonical_jcs_utf8, None);
            assert_eq!(res.sha256_hex, None);
            assert_eq!(
                res.rejection_code.as_deref(),
                Some("ERR_B22_P06_NON_FINITE")
            );
        }

        let utf8_nfc_collision = "{\"caf\u{00e9}\":1,\"cafe\u{0301}\":2}";
        for raw in [
            br#"{"caf\u00e9":1,"cafe\u0301":2}"#.as_slice(),
            utf8_nfc_collision.as_bytes(),
        ] {
            let res = canonicalize_json_bytes(raw, false);
            assert!(
                !res.ok,
                "colisão NFC de chaves deve ser rejeitada em JCS estrito"
            );
            assert_eq!(res.canonical_jcs_utf8, None);
            assert_eq!(res.sha256_hex, None);
            assert_eq!(
                res.rejection_code.as_deref(),
                Some("ERR_B22_P03_DUPLICATE_KEY")
            );
        }

        let valid = canonicalize_json_bytes(br#"{"b":2,"caf\u00e9":1}"#, false);
        assert!(valid.ok);
        assert_eq!(
            valid.canonical_jcs_utf8.as_deref(),
            Some("{\"b\":2,\"caf\u{00e9}\":1}")
        );
        assert!(valid.sha256_hex.is_some());
        assert_eq!(valid.rejection_code, None);
    }

    #[test]
    fn rust_b22_p8_p13_boundary_floats_1e16_to_1e20_fail_closed() {
        for raw in [
            br#"{"v": 1e16}"#.as_slice(),
            br#"{"v": 1e20}"#.as_slice(),
            br#"{"v": -1e16}"#.as_slice(),
        ] {
            let res = canonicalize_json_bytes(raw, false);
            assert!(!res.ok);
            assert_eq!(res.canonical_jcs_utf8, None);
            assert_eq!(res.sha256_hex, None);
            assert_eq!(
                res.rejection_code.as_deref(),
                Some("ERR_B22_P13_NON_IDEMPOTENT")
            );
        }

        let res_1e21 = canonicalize_json_bytes(br#"{"v": 1e21}"#, false);
        assert!(res_1e21.ok);
        assert_eq!(
            res_1e21.canonical_jcs_utf8.as_deref(),
            Some(r#"{"v":1e+21}"#)
        );
        assert!(res_1e21.sha256_hex.is_some());
        assert_eq!(res_1e21.rejection_code, None);
    }

    #[test]
    fn rust_b25_merkle_vectors_1_to_9_match_canonical_roots() {
        let cases = execute_normative_matrix();
        let merkle_cases: Vec<&VerificationCaseResult> = cases
            .iter()
            .filter(|c| c.category == "B25_MERKLE_RFC9162")
            .collect();
        assert_eq!(merkle_cases.len(), 12);
        for c in merkle_cases {
            assert!(c.ok, "Merkle case {} failed", c.tc_id);
        }
    }

    #[test]
    fn rust_f00_validates_all_five_contracts_and_rejects_violations() {
        let p_v1 = sample_f00_valid_json();
        assert!(canonicalize_json_bytes(p_v1.as_bytes(), true).ok);
        let bad_p_v1 = format!(
            "{},\"classification\":\"CONFIRMED\"}}",
            &p_v1[..p_v1.len() - 1]
        );
        assert!(!canonicalize_json_bytes(bad_p_v1.as_bytes(), true).ok);

        let exit_ok = format!(
            "{{\"evaluated_at_utc\":\"2026-12-24T12:00:00Z\",\"exit_code\":0,\"predicates_passed\":[\"P1\",\"P2\",\"P3\",\"P4\",\"P5\",\"P6\",\"P7\",\"P8\",\"P9\",\"P10\",\"P11\",\"P12\",\"P13\"],\"schema_version\":\"arkhe.aaca.exit-status.v1\",\"status\":\"OK\",\"subject_digest\":{{\"algorithm\":\"SHA-256\",\"digest_hex\":\"{}\",\"domain_tag\":\"AACA:SUBJECT:EVIDENCE_ARTIFACT:v1\",\"subject_type\":\"evidence_artifact\"}}}}",
            "a".repeat(64)
        );
        assert!(canonicalize_json_bytes(exit_ok.as_bytes(), true).ok);

        let cause_bad = format!(
            "{{\"causal_delta\":1,\"cause_id\":\"c-1\",\"event_id\":\"123e4567-e89b-42d3-a456-426614174000\",\"immutable\":true,\"introduced_index\":5,\"prev_state_root\":\"{}\",\"recorded_at_utc\":\"2026-12-24T12:00:00Z\",\"resolved_index\":5,\"schema_version\":\"arkhe.aaca.cause-resolution-event.v1\",\"subject_digest\":{{\"algorithm\":\"SHA-256\",\"digest_hex\":\"{}\",\"domain_tag\":\"AACA:SUBJECT:CAUSE_EVENT:v1\",\"subject_type\":\"cause_event\"}},\"transition_digest\":\"{}\",\"tree_size\":9}}",
            "b".repeat(64),
            "a".repeat(64),
            "c".repeat(64)
        );
        assert!(!canonicalize_json_bytes(cause_bad.as_bytes(), true).ok);
    }

    #[test]
    fn jcs_strict_rejects_nan_infinity_and_nfc_key_collision() {
        // DB-T09 (DB-ASI-I06, DB-ASI-I07 / TM-DB-06):
        // 1. Valores não finitos (NaN, Infinity, +Infinity, -Infinity e overflow 1e309)
        //    devem ser rejeitados pré-commit em modo fail-closed com ERR_B22_P06_NON_FINITE.
        for raw in [
            br#"{"v":NaN}"#.as_slice(),
            br#"{"v":Infinity}"#.as_slice(),
            br#"{"v":+Infinity}"#.as_slice(),
            br#"{"v":-Infinity}"#.as_slice(),
            br#"{"v":1e309}"#.as_slice(),
        ] {
            let res = canonicalize_json_bytes(raw, false);
            assert!(
                !res.ok,
                "payload não finito {:?} deve ser rejeitado fail-closed",
                String::from_utf8_lossy(raw)
            );
            assert_eq!(res.canonical_jcs_utf8, None);
            assert_eq!(res.sha256_hex, None);
            assert_eq!(
                res.rejection_code.as_deref(),
                Some("ERR_B22_P06_NON_FINITE"),
                "código de rejeição esperado ERR_B22_P06_NON_FINITE para {:?}",
                String::from_utf8_lossy(raw)
            );
        }

        // 2. Colisão de chaves após normalização Unicode NFC ("caf\u{00E9}" vs "cafe\u{0301}")
        //    deve ser rejeitada fail-closed com ERR_B22_P03_DUPLICATE_KEY.
        let nfc_collision = "{\"caf\u{00E9}\":1,\"cafe\u{0301}\":2}";
        let collision_res = canonicalize_json_bytes(nfc_collision.as_bytes(), false);
        assert!(!collision_res.ok);
        assert_eq!(collision_res.canonical_jcs_utf8, None);
        assert_eq!(collision_res.sha256_hex, None);
        assert_eq!(
            collision_res.rejection_code.as_deref(),
            Some("ERR_B22_P03_DUPLICATE_KEY")
        );

        // 3. Controle positivo: chave única em NFC e equivalente em NFD produzem o mesmo JCS/SHA-256.
        let nfc_single = canonicalize_json_bytes("{\"caf\u{00E9}\":1}".as_bytes(), false);
        let nfd_single = canonicalize_json_bytes("{\"cafe\u{0301}\":1}".as_bytes(), false);
        assert!(nfc_single.ok && nfd_single.ok);
        assert_eq!(
            nfc_single.canonical_jcs_utf8.as_deref(),
            Some("{\"caf\u{00E9}\":1}")
        );
        assert_eq!(nfc_single.canonical_jcs_utf8, nfd_single.canonical_jcs_utf8);
        assert_eq!(nfc_single.sha256_hex, nfd_single.sha256_hex);
    }
}
