//! Verificador independente em Rust para o pacote executável `AACA-F0.2`.
//!
//! Implementa de forma totalmente isolada (zero código compartilhado com Python)
//! a matriz normativa `TC-157..TC-210+` da especificação `AACA-F0.1`:
//! - Pipeline de canonicalização B27/B22 (`Strict JSON -> Unicode 15.0.0 NFC -> Schema F0.0 -> RFC 8785 JCS -> SHA-256`);
//! - Árvore de Merkle iterativa RFC 9162 (B25, vetores `1..9`, inclusão §2.1.3.2 e consistência §2.1.4.2);
//! - Verificação determinística de máquina de estados B23 (`Reserve`/`Confirm`/`Abandon`,
//!   idempotência antes de `RESERVED`, invariantes SQLite `WAL + synchronous=FULL` e recuperação pós-crash);
//! - Invariante causal estrita B24 (`resolved_index > introduced_index`, `TC-236`);
//! - Framing binário injetivo B26 (`ResultDigestInput`, `TransitionDigestInput`);
//! - Verificador em 3 níveis do Mutation Runner A3 (`EvidenceManifest`, `MutationResult`,
//!   `MutationReport`) para `M01..M07` sem promoção por score parcial (`INCOMPLETE`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

pub const AACA_F02_SCHEMA_VERSION: &str = "arkhe.aaca.f02.v1";
pub const EMPTY_MERKLE_ROOT_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

pub const MAX_PAYLOAD_BYTES: usize = 1_048_576;
pub const MAX_JSON_DEPTH: usize = 32;
pub const MAX_OBJECT_KEYS: usize = 1_024;
pub const MAX_ARRAY_ELEMENTS: usize = 4_096;
pub const MAX_STRING_BYTES: usize = 65_536;
pub const MAX_TOTAL_NODES: usize = 16_384;
pub const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

pub const PREREGISTERED_A3_MUTANTS: [&str; 7] = ["M01", "M02", "M03", "M04", "M05", "M06", "M07"];

const VALID_ALGORITHMS: [&str; 23] = [
    "A1", "A2", "A3", "A4", "A5", "A6", "A7", "A8", "A9", "A10", "A11", "A12", "A13", "A14", "A15",
    "A16", "A17", "A18", "A19", "A20", "A21", "A22", "A23",
];

const VALID_GATES: [&str; 9] = [
    "A-G0", "A-G1", "A-G2", "A-G3", "A-G4", "A-G5", "A-G6", "A-G7", "A-G8",
];

const VALID_EPISTEMIC_STATES: [&str; 8] = [
    "SPECIFIED",
    "IMPLEMENTED",
    "VERIFIED",
    "INDEPENDENTLY_VERIFIED",
    "EMPIRICALLY_TESTED",
    "CALIBRATED_UNDER_SHIFT",
    "FORMALLY_VERIFIED",
    "PRODUCTION_CONTAINED",
];

#[derive(Debug, Clone, Deserialize)]
pub struct F02BatchInput {
    pub cases: Vec<F02TestCase>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct F02TestCase {
    pub case_id: String,
    pub category: String,
    pub payload: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct F02CaseOutcome {
    pub canonical_output: Option<String>,
    pub case_id: String,
    pub category: String,
    pub digest_hex: Option<String>,
    pub error_code: Option<String>,
    pub ok: bool,
    pub verdict: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct F02BatchReport {
    pub total_cases: usize,
    pub outcomes: Vec<F02CaseOutcome>,
    pub canonical_report_bytes: Vec<u8>,
    pub report_sha256: String,
}

#[derive(Debug, Clone, PartialEq)]
enum StrictJson {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Array(Vec<StrictJson>),
    Object(Vec<(String, StrictJson)>),
}

#[derive(Debug, Clone, Copy)]
struct CanonicalLimits {
    max_bytes: usize,
    max_depth: usize,
    max_keys: usize,
    max_array_elements: usize,
    max_string_bytes: usize,
    max_total_nodes: usize,
}

impl Default for CanonicalLimits {
    fn default() -> Self {
        Self {
            max_bytes: MAX_PAYLOAD_BYTES,
            max_depth: MAX_JSON_DEPTH,
            max_keys: MAX_OBJECT_KEYS,
            max_array_elements: MAX_ARRAY_ELEMENTS,
            max_string_bytes: MAX_STRING_BYTES,
            max_total_nodes: MAX_TOTAL_NODES,
        }
    }
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let out = hasher.finalize();
    let mut buf = [0u8; 32];
    buf.copy_from_slice(&out);
    buf
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256_bytes(data))
}

fn is_valid_hex64_lower(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn decode_hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let decoded = hex::decode(s).ok()?;
    if decoded.len() != 32 {
        return None;
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&decoded);
    Some(arr)
}

// ---------------------------------------------------------------------------
// B22 / B27 — Strict RFC 8259 JSON + Unicode 15.0 NFC + Schema F0.0 + RFC 8785 JCS
// ---------------------------------------------------------------------------

struct StrictJsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    limits: CanonicalLimits,
    total_nodes: usize,
}

impl<'a> StrictJsonParser<'a> {
    fn new(input: &'a str, limits: CanonicalLimits) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            limits,
            total_nodes: 0,
        }
    }

    fn bump_node(&mut self) -> Result<(), &'static str> {
        self.total_nodes += 1;
        if self.total_nodes > self.limits.max_total_nodes {
            return Err("ERR_B22_P11_AGGREGATE_LIMIT");
        }
        Ok(())
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_root(&mut self) -> Result<StrictJson, &'static str> {
        self.skip_ws();
        let val = self.parse_value(1)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err("ERR_B22_P04_INVALID_JSON");
        }
        Ok(val)
    }

    fn parse_value(&mut self, depth: usize) -> Result<StrictJson, &'static str> {
        self.skip_ws();
        self.bump_node()?;
        match self.peek() {
            Some(b'n') => self.parse_null(),
            Some(b't') => self.parse_true(),
            Some(b'f') => self.parse_false(),
            Some(b'"') => self.parse_string().map(StrictJson::Str),
            Some(b'[') => {
                if depth > self.limits.max_depth {
                    return Err("ERR_B22_P09_MAX_DEPTH");
                }
                self.parse_array(depth)
            }
            Some(b'{') => {
                if depth > self.limits.max_depth {
                    return Err("ERR_B22_P09_MAX_DEPTH");
                }
                self.parse_object(depth)
            }
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(b'N' | b'I' | b'+') => {
                // Rejeita explicitamente NaN / Infinity / +Infinity (P6)
                if self.bytes[self.pos..].starts_with(b"NaN")
                    || self.bytes[self.pos..].starts_with(b"Infinity")
                    || self.bytes[self.pos..].starts_with(b"+Infinity")
                {
                    return Err("ERR_B22_P06_NON_FINITE");
                }
                Err("ERR_B22_P04_INVALID_JSON")
            }
            _ => Err("ERR_B22_P04_INVALID_JSON"),
        }
    }

    fn parse_null(&mut self) -> Result<StrictJson, &'static str> {
        if self.bytes[self.pos..].starts_with(b"null") {
            self.pos += 4;
            Ok(StrictJson::Null)
        } else {
            Err("ERR_B22_P04_INVALID_JSON")
        }
    }

    fn parse_true(&mut self) -> Result<StrictJson, &'static str> {
        if self.bytes[self.pos..].starts_with(b"true") {
            self.pos += 4;
            Ok(StrictJson::Bool(true))
        } else {
            Err("ERR_B22_P04_INVALID_JSON")
        }
    }

    fn parse_false(&mut self) -> Result<StrictJson, &'static str> {
        if self.bytes[self.pos..].starts_with(b"false") {
            self.pos += 5;
            Ok(StrictJson::Bool(false))
        } else {
            Err("ERR_B22_P04_INVALID_JSON")
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, &'static str> {
        if self.pos + 4 > self.bytes.len() {
            return Err("ERR_B22_P04_INVALID_JSON");
        }
        let slice = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| "ERR_B22_P01_INVALID_UTF8")?;
        let code = u16::from_str_radix(slice, 16).map_err(|_| "ERR_B22_P04_INVALID_JSON")?;
        self.pos += 4;
        Ok(code)
    }

    fn parse_string(&mut self) -> Result<String, &'static str> {
        if self.peek() != Some(b'"') {
            return Err("ERR_B22_P04_INVALID_JSON");
        }
        self.pos += 1;
        let mut raw = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    if raw.len() > self.limits.max_string_bytes {
                        return Err("ERR_B22_P11_AGGREGATE_LIMIT");
                    }
                    let normalized: String = raw.nfc().collect();
                    if normalized.len() > self.limits.max_string_bytes {
                        return Err("ERR_B22_P11_AGGREGATE_LIMIT");
                    }
                    return Ok(normalized);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self.peek().ok_or("ERR_B22_P04_INVALID_JSON")?;
                    self.pos += 1;
                    match esc {
                        b'"' => raw.push('"'),
                        b'\\' => raw.push('\\'),
                        b'/' => raw.push('/'),
                        b'b' => raw.push('\u{0008}'),
                        b'f' => raw.push('\u{000C}'),
                        b'n' => raw.push('\n'),
                        b'r' => raw.push('\r'),
                        b't' => raw.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                // Exige low surrogate pareado
                                if self.pos + 2 > self.bytes.len()
                                    || self.bytes[self.pos] != b'\\'
                                    || self.bytes[self.pos + 1] != b'u'
                                {
                                    return Err("ERR_B22_P01_INVALID_UTF8");
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err("ERR_B22_P01_INVALID_UTF8");
                                }
                                let scalar = 0x10000
                                    + (((u32::from(code) - 0xD800) << 10)
                                        | (u32::from(low) - 0xDC00));
                                let ch =
                                    char::from_u32(scalar).ok_or("ERR_B22_P01_INVALID_UTF8")?;
                                raw.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err("ERR_B22_P01_INVALID_UTF8");
                            } else {
                                let ch = char::from_u32(u32::from(code))
                                    .ok_or("ERR_B22_P01_INVALID_UTF8")?;
                                raw.push(ch);
                            }
                        }
                        _ => return Err("ERR_B22_P04_INVALID_JSON"),
                    }
                }
                0x00..=0x1F => return Err("ERR_B22_P04_INVALID_JSON"),
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| "ERR_B22_P01_INVALID_UTF8")?;
                    let ch = rest.chars().next().ok_or("ERR_B22_P04_INVALID_JSON")?;
                    raw.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err("ERR_B22_P04_INVALID_JSON")
    }

    fn parse_number(&mut self) -> Result<StrictJson, &'static str> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
            if self.bytes[self.pos..].starts_with(b"Infinity") {
                return Err("ERR_B22_P06_NON_FINITE");
            }
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err("ERR_B22_P04_INVALID_JSON");
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err("ERR_B22_P04_INVALID_JSON"),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("ERR_B22_P04_INVALID_JSON");
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("ERR_B22_P04_INVALID_JSON");
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "ERR_B22_P04_INVALID_JSON")?;

        if !is_float {
            let parsed = slice
                .parse::<i64>()
                .map_err(|_| "ERR_B22_P08_UNSAFE_INTEGER")?;
            if parsed.abs() > MAX_SAFE_INTEGER {
                return Err("ERR_B22_P08_UNSAFE_INTEGER");
            }
            return Ok(StrictJson::Int(if parsed == 0 { 0 } else { parsed }));
        }

        let val = slice
            .parse::<f64>()
            .map_err(|_| "ERR_B22_P05_NUMERIC_DOMAIN")?;
        if !val.is_finite() {
            return Err("ERR_B22_P06_NON_FINITE");
        }
        // Detecta underflow silencioso para 0.0 quando a mantissa tem dígito não nulo
        let mantissa_part = slice.split(['e', 'E']).next().unwrap_or(slice);
        let has_nonzero_digit = mantissa_part.bytes().any(|b| (b'1'..=b'9').contains(&b));
        if val == 0.0 && has_nonzero_digit {
            return Err("ERR_B22_P05_NUMERIC_DOMAIN");
        }
        if val == 0.0 {
            return Ok(StrictJson::Int(0));
        }
        Ok(StrictJson::Float(val))
    }

    fn parse_array(&mut self, depth: usize) -> Result<StrictJson, &'static str> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(StrictJson::Array(items));
        }
        loop {
            let item = self.parse_value(depth + 1)?;
            items.push(item);
            if items.len() > self.limits.max_array_elements {
                return Err("ERR_B22_P11_AGGREGATE_LIMIT");
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(b']') {
                        return Err("ERR_B22_P04_INVALID_JSON");
                    }
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(StrictJson::Array(items));
                }
                _ => return Err("ERR_B22_P04_INVALID_JSON"),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<StrictJson, &'static str> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut entries: Vec<(String, StrictJson)> = Vec::new();
        let mut seen_keys: BTreeSet<String> = BTreeSet::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(StrictJson::Object(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            if !seen_keys.insert(key.clone()) {
                return Err("ERR_B22_P03_DUPLICATE_KEY");
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("ERR_B22_P04_INVALID_JSON");
            }
            self.pos += 1;
            let val = self.parse_value(depth + 1)?;
            entries.push((key, val));
            if entries.len() > self.limits.max_keys {
                return Err("ERR_B22_P11_AGGREGATE_LIMIT");
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(b'}') {
                        return Err("ERR_B22_P04_INVALID_JSON");
                    }
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(StrictJson::Object(entries));
                }
                _ => return Err("ERR_B22_P04_INVALID_JSON"),
            }
        }
    }
}

fn jcs_escape_string(s: &str, out: &mut String) {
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
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Serializa `f64` finito segundo ECMAScript `Number::toString` (RFC 8785 §3.2.2.3).
pub fn jcs_format_f64(value: f64) -> Result<String, &'static str> {
    if !value.is_finite() {
        return Err("ERR_B22_P06_NON_FINITE");
    }
    if value == 0.0 {
        return Ok("0".to_string());
    }
    let sign = if value < 0.0 { "-" } else { "" };
    let abs_val = value.abs();

    // `format!("{abs_val:e}")` em Rust usa a representação decimal mais curta (Dragonbox/Grisu)
    // com round-trip exato para IEEE-754 binary64.
    let sci = format!("{abs_val:e}");
    let (mantissa, exp_str) = sci.split_once('e').ok_or("ERR_B22_P05_NUMERIC_DOMAIN")?;
    let mut exp: i32 = exp_str.parse().map_err(|_| "ERR_B22_P05_NUMERIC_DOMAIN")?;
    let raw_digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let frac_len = mantissa
        .split_once('.')
        .map(|(_, f)| f.len() as i32)
        .unwrap_or(0);
    exp -= frac_len;

    let digits = raw_digits.trim_end_matches('0');
    exp += (raw_digits.len() - digits.len()) as i32;

    let k = digits.len() as i32;
    let n = k + exp;

    if k <= n && n <= 21 {
        let mut s = String::from(sign);
        s.push_str(digits);
        for _ in 0..(n - k) {
            s.push('0');
        }
        Ok(s)
    } else if 0 < n && n <= 21 {
        let split = n as usize;
        Ok(format!("{sign}{}.{}", &digits[..split], &digits[split..]))
    } else if -6 < n && n <= 0 {
        let mut s = String::from(sign);
        s.push_str("0.");
        for _ in 0..(-n) {
            s.push('0');
        }
        s.push_str(digits);
        Ok(s)
    } else {
        let e = n - 1;
        let e_sign = if e > 0 { '+' } else { '-' };
        if k == 1 {
            Ok(format!("{sign}{digits}e{e_sign}{}", e.abs()))
        } else {
            Ok(format!(
                "{sign}{}.{}e{e_sign}{}",
                &digits[..1],
                &digits[1..],
                e.abs()
            ))
        }
    }
}

fn encode_jcs(val: &StrictJson, out: &mut String) -> Result<(), &'static str> {
    match val {
        StrictJson::Null => out.push_str("null"),
        StrictJson::Bool(true) => out.push_str("true"),
        StrictJson::Bool(false) => out.push_str("false"),
        StrictJson::Int(n) => {
            use std::fmt::Write as _;
            let _ = write!(out, "{n}");
        }
        StrictJson::Float(f) => {
            let formatted = jcs_format_f64(*f)?;
            out.push_str(&formatted);
        }
        StrictJson::Str(s) => jcs_escape_string(s, out),
        StrictJson::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                encode_jcs(item, out)?;
            }
            out.push(']');
        }
        StrictJson::Object(entries) => {
            let mut sorted: Vec<&(String, StrictJson)> = entries.iter().collect();
            sorted.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (idx, (k, v)) in sorted.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                jcs_escape_string(k, out);
                out.push(':');
                encode_jcs(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn validate_schema_f00(val: &StrictJson, schema_id: &str) -> Result<(), &'static str> {
    if schema_id != "aaca.f0.artifact.v1" {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    }
    let StrictJson::Object(entries) = val else {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    };
    let map: BTreeMap<&str, &StrictJson> = entries.iter().map(|(k, v)| (k.as_str(), v)).collect();
    let required = [
        "algorithm_id",
        "epistemic_state",
        "gate_id",
        "payload_digest",
        "schema_version",
    ];
    if map.len() != required.len() {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    }
    for req in required {
        if !map.contains_key(req) {
            return Err("ERR_F00_SCHEMA_VIOLATION");
        }
    }
    match map.get("schema_version") {
        Some(StrictJson::Str(s)) if s == "aaca.f0.artifact.v1" => {}
        _ => return Err("ERR_F00_SCHEMA_VIOLATION"),
    }
    match map.get("algorithm_id") {
        Some(StrictJson::Str(s)) if VALID_ALGORITHMS.contains(&s.as_str()) => {}
        _ => return Err("ERR_F00_SCHEMA_VIOLATION"),
    }
    match map.get("gate_id") {
        Some(StrictJson::Str(s)) if VALID_GATES.contains(&s.as_str()) => {}
        _ => return Err("ERR_F00_SCHEMA_VIOLATION"),
    }
    match map.get("epistemic_state") {
        Some(StrictJson::Str(s)) if VALID_EPISTEMIC_STATES.contains(&s.as_str()) => {}
        _ => return Err("ERR_F00_SCHEMA_VIOLATION"),
    }
    match map.get("payload_digest") {
        Some(StrictJson::Str(s)) if is_valid_hex64_lower(s) && s != &"0".repeat(64) => {}
        _ => return Err("ERR_F00_SCHEMA_VIOLATION"),
    }
    Ok(())
}

fn canonicalize_b27(
    raw_bytes: &[u8],
    schema_id: Option<&str>,
    limits: CanonicalLimits,
) -> Result<(String, String), &'static str> {
    if raw_bytes.len() > limits.max_bytes {
        return Err("ERR_B22_P10_MAX_BYTES");
    }
    let text = std::str::from_utf8(raw_bytes).map_err(|_| "ERR_B22_P01_INVALID_UTF8")?;
    let mut parser = StrictJsonParser::new(text, limits);
    let parsed = parser.parse_root()?;
    if let Some(sid) = schema_id {
        validate_schema_f00(&parsed, sid)?;
    }
    let mut jcs = String::new();
    encode_jcs(&parsed, &mut jcs)?;
    if jcs.len() > limits.max_bytes {
        return Err("ERR_B22_P10_MAX_BYTES");
    }
    // P13 — Idempotência bit-a-bit: JCS(NFC(JCS(NFC(x)))) == JCS(NFC(x))
    let mut reparser = StrictJsonParser::new(&jcs, limits);
    let reparsed = reparser
        .parse_root()
        .map_err(|_| "ERR_B22_P13_NON_IDEMPOTENT")?;
    let mut jcs2 = String::new();
    encode_jcs(&reparsed, &mut jcs2).map_err(|_| "ERR_B22_P13_NON_IDEMPOTENT")?;
    if jcs != jcs2 {
        return Err("ERR_B22_P13_NON_IDEMPOTENT");
    }
    let digest = sha256_hex(jcs.as_bytes());
    Ok((jcs, digest))
}

fn canonicalize_serde_value(val: &Value) -> Result<(String, String), &'static str> {
    let raw = serde_json::to_vec(val).map_err(|_| "ERR_B22_P04_INVALID_JSON")?;
    canonicalize_b27(&raw, None, CanonicalLimits::default())
}

// ---------------------------------------------------------------------------
// B25 — Merkle RFC 9162 iterativo (§2.1.1, §2.1.3.2, §2.1.4.2)
// ---------------------------------------------------------------------------

pub fn merkle_hash_leaf(leaf: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(1 + leaf.len());
    buf.push(0x00);
    buf.extend_from_slice(leaf);
    sha256_bytes(&buf)
}

pub fn merkle_hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 65];
    buf[0] = 0x01;
    buf[1..33].copy_from_slice(left);
    buf[33..65].copy_from_slice(right);
    sha256_bytes(&buf)
}

pub fn merkle_reconstruct_iterative(
    leaf_hash: &[u8; 32],
    leaf_index: u64,
    tree_size: u64,
    audit_path: &[[u8; 32]],
) -> Result<[u8; 32], &'static str> {
    if tree_size == 0 || leaf_index >= tree_size {
        return Err("ERR_B25_INVALID_INDEX");
    }
    let mut fn_idx = leaf_index;
    let mut sn_idx = tree_size - 1;
    let mut current = *leaf_hash;

    for sibling in audit_path {
        if sn_idx == 0 {
            return Err("ERR_B25_EXTRA_PATH_NODES");
        }
        if (fn_idx & 1) == 1 || fn_idx == sn_idx {
            current = merkle_hash_node(sibling, &current);
            while fn_idx != 0 && (fn_idx & 1) == 0 {
                fn_idx >>= 1;
                sn_idx >>= 1;
            }
        } else {
            current = merkle_hash_node(&current, sibling);
        }
        fn_idx >>= 1;
        sn_idx >>= 1;
    }

    if sn_idx != 0 {
        return Err("ERR_B25_INCOMPLETE_PATH");
    }
    Ok(current)
}

pub fn merkle_verify_consistency_iterative(
    first: u64,
    second: u64,
    first_hash: &[u8; 32],
    second_hash: &[u8; 32],
    proof: &[[u8; 32]],
) -> bool {
    if first == 0 || first > second {
        return false;
    }
    if first == second {
        return proof.is_empty() && first_hash == second_hash;
    }
    if proof.is_empty() {
        return false;
    }

    let mut path: Vec<[u8; 32]> = Vec::with_capacity(proof.len() + 1);
    if (first & (first - 1)) == 0 {
        path.push(*first_hash);
    }
    path.extend_from_slice(proof);

    let mut fn_idx = first - 1;
    let mut sn_idx = second - 1;
    while (fn_idx & 1) == 1 {
        fn_idx >>= 1;
        sn_idx >>= 1;
    }

    let mut fr = path[0];
    let mut sr = path[0];

    for c in &path[1..] {
        if sn_idx == 0 {
            return false;
        }
        if (fn_idx & 1) == 1 || fn_idx == sn_idx {
            fr = merkle_hash_node(c, &fr);
            sr = merkle_hash_node(c, &sr);
            while fn_idx != 0 && (fn_idx & 1) == 0 {
                fn_idx >>= 1;
                sn_idx >>= 1;
            }
        } else {
            sr = merkle_hash_node(&sr, c);
        }
        fn_idx >>= 1;
        sn_idx >>= 1;
    }

    sn_idx == 0 && &fr == first_hash && &sr == second_hash
}

// ---------------------------------------------------------------------------
// B26 — Framing binário injetivo (ResultDigestInput & TransitionDigestInput)
// ---------------------------------------------------------------------------

fn push_lp32(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

fn frame_result_digest_input(
    schema_version: u32,
    algorithm_id: &str,
    tx_id: &str,
    input_jcs_sha256: &[u8; 32],
    outcome_status: &str,
    canonical_result_jcs: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"AACA-F0.1:RESULT_DIGEST:v1\x00");
    buf.extend_from_slice(&schema_version.to_be_bytes());
    push_lp32(&mut buf, algorithm_id.nfc().collect::<String>().as_bytes());
    push_lp32(&mut buf, tx_id.nfc().collect::<String>().as_bytes());
    buf.extend_from_slice(input_jcs_sha256);
    push_lp32(
        &mut buf,
        outcome_status.nfc().collect::<String>().as_bytes(),
    );
    push_lp32(&mut buf, canonical_result_jcs);
    buf
}

#[allow(clippy::too_many_arguments)]
fn frame_transition_digest_input(
    introduced_index: u64,
    resolved_index: u64,
    prev_state_root: &[u8; 32],
    result_digest: &[u8; 32],
    from_q: &str,
    to_q: &str,
    from_r: &str,
    to_r: &str,
    idempotency_key: &str,
) -> Result<Vec<u8>, &'static str> {
    if resolved_index <= introduced_index {
        return Err("ERR_CAUSE_RESOLUTION_ORDER");
    }
    let mut buf = Vec::new();
    buf.extend_from_slice(b"AACA-F0.1:TRANSITION_DIGEST:v1\x00");
    buf.extend_from_slice(&introduced_index.to_be_bytes());
    buf.extend_from_slice(&resolved_index.to_be_bytes());
    buf.extend_from_slice(prev_state_root);
    buf.extend_from_slice(result_digest);
    push_lp32(&mut buf, from_q.nfc().collect::<String>().as_bytes());
    push_lp32(&mut buf, to_q.nfc().collect::<String>().as_bytes());
    push_lp32(&mut buf, from_r.nfc().collect::<String>().as_bytes());
    push_lp32(&mut buf, to_r.nfc().collect::<String>().as_bytes());
    push_lp32(
        &mut buf,
        idempotency_key.nfc().collect::<String>().as_bytes(),
    );
    Ok(buf)
}

// ---------------------------------------------------------------------------
// Avaliadores por categoria (TC-157..TC-210+)
// ---------------------------------------------------------------------------

fn eval_canonicalization(case_id: &str, payload: &Value) -> F02CaseOutcome {
    let raw_hex = payload.get("raw_hex").and_then(Value::as_str).unwrap_or("");
    let Ok(raw_bytes) = hex::decode(raw_hex) else {
        return F02CaseOutcome {
            canonical_output: None,
            case_id: case_id.to_string(),
            category: "canonicalization".to_string(),
            digest_hex: None,
            error_code: Some("ERR_B22_P04_INVALID_JSON".to_string()),
            ok: false,
            verdict: "REJECT".to_string(),
        };
    };
    let schema_id = payload.get("schema_id").and_then(Value::as_str);
    let mut limits = CanonicalLimits::default();
    if let Some(v) = payload.get("max_bytes").and_then(Value::as_u64) {
        limits.max_bytes = v as usize;
    }
    if let Some(v) = payload.get("max_depth").and_then(Value::as_u64) {
        limits.max_depth = v as usize;
    }
    if let Some(v) = payload.get("max_keys").and_then(Value::as_u64) {
        limits.max_keys = v as usize;
    }
    if let Some(v) = payload.get("max_array_elements").and_then(Value::as_u64) {
        limits.max_array_elements = v as usize;
    }
    if let Some(v) = payload.get("max_string_bytes").and_then(Value::as_u64) {
        limits.max_string_bytes = v as usize;
    }
    if let Some(v) = payload.get("max_total_nodes").and_then(Value::as_u64) {
        limits.max_total_nodes = v as usize;
    }

    match canonicalize_b27(&raw_bytes, schema_id, limits) {
        Ok((jcs, digest)) => F02CaseOutcome {
            canonical_output: Some(jcs),
            case_id: case_id.to_string(),
            category: "canonicalization".to_string(),
            digest_hex: Some(digest),
            error_code: None,
            ok: true,
            verdict: "PASS".to_string(),
        },
        Err(code) => F02CaseOutcome {
            canonical_output: None,
            case_id: case_id.to_string(),
            category: "canonicalization".to_string(),
            digest_hex: None,
            error_code: Some(code.to_string()),
            ok: false,
            verdict: "REJECT".to_string(),
        },
    }
}

fn eval_merkle(case_id: &str, payload: &Value) -> F02CaseOutcome {
    let mode = payload.get("mode").and_then(Value::as_str).unwrap_or("");
    match mode {
        "empty" => {
            let computed = sha256_hex(b"");
            let expected = payload
                .get("expected_root")
                .and_then(Value::as_str)
                .unwrap_or("");
            if computed == expected {
                F02CaseOutcome {
                    canonical_output: None,
                    case_id: case_id.to_string(),
                    category: "merkle".to_string(),
                    digest_hex: Some(computed),
                    error_code: None,
                    ok: true,
                    verdict: "PASS".to_string(),
                }
            } else {
                F02CaseOutcome {
                    canonical_output: None,
                    case_id: case_id.to_string(),
                    category: "merkle".to_string(),
                    digest_hex: None,
                    error_code: Some("ERR_B25_ROOT_MISMATCH".to_string()),
                    ok: false,
                    verdict: "REJECT".to_string(),
                }
            }
        }
        "inclusion" => {
            let leaf_hash = if let Some(h) = payload.get("leaf_hash_hex").and_then(Value::as_str) {
                match decode_hex32(h) {
                    Some(b) => b,
                    None => {
                        return F02CaseOutcome {
                            canonical_output: None,
                            case_id: case_id.to_string(),
                            category: "merkle".to_string(),
                            digest_hex: None,
                            error_code: Some("ERR_B25_INVALID_LEAF_HASH".to_string()),
                            ok: false,
                            verdict: "REJECT".to_string(),
                        }
                    }
                }
            } else if let Some(leaf_utf8) = payload.get("leaf_utf8").and_then(Value::as_str) {
                merkle_hash_leaf(leaf_utf8.as_bytes())
            } else {
                return F02CaseOutcome {
                    canonical_output: None,
                    case_id: case_id.to_string(),
                    category: "merkle".to_string(),
                    digest_hex: None,
                    error_code: Some("ERR_B25_INVALID_LEAF_HASH".to_string()),
                    ok: false,
                    verdict: "REJECT".to_string(),
                };
            };

            let leaf_index_i64 = payload
                .get("leaf_index")
                .and_then(Value::as_i64)
                .unwrap_or(-1);
            let tree_size_i64 = payload
                .get("tree_size")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            if leaf_index_i64 < 0 || tree_size_i64 <= 0 {
                return F02CaseOutcome {
                    canonical_output: None,
                    case_id: case_id.to_string(),
                    category: "merkle".to_string(),
                    digest_hex: None,
                    error_code: Some("ERR_B25_INVALID_INDEX".to_string()),
                    ok: false,
                    verdict: "REJECT".to_string(),
                };
            }

            let Some(path_arr) = payload.get("audit_path").and_then(Value::as_array) else {
                return F02CaseOutcome {
                    canonical_output: None,
                    case_id: case_id.to_string(),
                    category: "merkle".to_string(),
                    digest_hex: None,
                    error_code: Some("ERR_B25_INVALID_PATH_NODE".to_string()),
                    ok: false,
                    verdict: "REJECT".to_string(),
                };
            };

            let mut audit_path = Vec::with_capacity(path_arr.len());
            for item in path_arr {
                let Some(hex_str) = item.as_str() else {
                    return F02CaseOutcome {
                        canonical_output: None,
                        case_id: case_id.to_string(),
                        category: "merkle".to_string(),
                        digest_hex: None,
                        error_code: Some("ERR_B25_INVALID_PATH_NODE".to_string()),
                        ok: false,
                        verdict: "REJECT".to_string(),
                    };
                };
                let Some(bytes32) = decode_hex32(hex_str) else {
                    return F02CaseOutcome {
                        canonical_output: None,
                        case_id: case_id.to_string(),
                        category: "merkle".to_string(),
                        digest_hex: None,
                        error_code: Some("ERR_B25_INVALID_PATH_NODE".to_string()),
                        ok: false,
                        verdict: "REJECT".to_string(),
                    };
                };
                audit_path.push(bytes32);
            }

            match merkle_reconstruct_iterative(
                &leaf_hash,
                leaf_index_i64 as u64,
                tree_size_i64 as u64,
                &audit_path,
            ) {
                Ok(root) => {
                    let root_hex = hex::encode(root);
                    let expected = payload
                        .get("expected_root")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if root_hex == expected {
                        F02CaseOutcome {
                            canonical_output: None,
                            case_id: case_id.to_string(),
                            category: "merkle".to_string(),
                            digest_hex: Some(root_hex),
                            error_code: None,
                            ok: true,
                            verdict: "PASS".to_string(),
                        }
                    } else {
                        F02CaseOutcome {
                            canonical_output: None,
                            case_id: case_id.to_string(),
                            category: "merkle".to_string(),
                            digest_hex: None,
                            error_code: Some("ERR_B25_ROOT_MISMATCH".to_string()),
                            ok: false,
                            verdict: "REJECT".to_string(),
                        }
                    }
                }
                Err(code) => F02CaseOutcome {
                    canonical_output: None,
                    case_id: case_id.to_string(),
                    category: "merkle".to_string(),
                    digest_hex: None,
                    error_code: Some(code.to_string()),
                    ok: false,
                    verdict: "REJECT".to_string(),
                },
            }
        }
        "consistency" => {
            let first = payload.get("first").and_then(Value::as_u64).unwrap_or(0);
            let second = payload.get("second").and_then(Value::as_u64).unwrap_or(0);
            let first_hash = payload
                .get("first_hash")
                .and_then(Value::as_str)
                .and_then(decode_hex32);
            let second_hash = payload
                .get("second_hash")
                .and_then(Value::as_str)
                .and_then(decode_hex32);
            let proof_arr = payload.get("proof").and_then(Value::as_array);

            let (Some(fh), Some(sh), Some(pa)) = (first_hash, second_hash, proof_arr) else {
                return F02CaseOutcome {
                    canonical_output: None,
                    case_id: case_id.to_string(),
                    category: "merkle".to_string(),
                    digest_hex: None,
                    error_code: Some("ERR_B25_CONSISTENCY_FAILED".to_string()),
                    ok: false,
                    verdict: "REJECT".to_string(),
                };
            };

            let mut proof = Vec::with_capacity(pa.len());
            for item in pa {
                let Some(b) = item.as_str().and_then(decode_hex32) else {
                    return F02CaseOutcome {
                        canonical_output: None,
                        case_id: case_id.to_string(),
                        category: "merkle".to_string(),
                        digest_hex: None,
                        error_code: Some("ERR_B25_CONSISTENCY_FAILED".to_string()),
                        ok: false,
                        verdict: "REJECT".to_string(),
                    };
                };
                proof.push(b);
            }

            if merkle_verify_consistency_iterative(first, second, &fh, &sh, &proof) {
                F02CaseOutcome {
                    canonical_output: None,
                    case_id: case_id.to_string(),
                    category: "merkle".to_string(),
                    digest_hex: Some(hex::encode(sh)),
                    error_code: None,
                    ok: true,
                    verdict: "PASS".to_string(),
                }
            } else {
                F02CaseOutcome {
                    canonical_output: None,
                    case_id: case_id.to_string(),
                    category: "merkle".to_string(),
                    digest_hex: None,
                    error_code: Some("ERR_B25_CONSISTENCY_FAILED".to_string()),
                    ok: false,
                    verdict: "REJECT".to_string(),
                }
            }
        }
        _ => F02CaseOutcome {
            canonical_output: None,
            case_id: case_id.to_string(),
            category: "merkle".to_string(),
            digest_hex: None,
            error_code: Some("ERR_B25_INVALID_MODE".to_string()),
            ok: false,
            verdict: "REJECT".to_string(),
        },
    }
}

fn eval_b23_crash_trace(case_id: &str, payload: &Value) -> F02CaseOutcome {
    let pragmas = payload.get("pragmas");
    let jm = pragmas
        .and_then(|p| p.get("journal_mode"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let sync = pragmas
        .and_then(|p| p.get("synchronous"))
        .and_then(Value::as_i64)
        .unwrap_or(-1);
    let fk = pragmas
        .and_then(|p| p.get("foreign_keys"))
        .and_then(Value::as_i64)
        .unwrap_or(-1);

    if jm != "wal" || sync != 2 || fk != 1 {
        return F02CaseOutcome {
            canonical_output: None,
            case_id: case_id.to_string(),
            category: "b23_crash_trace".to_string(),
            digest_hex: None,
            error_code: Some("ERR_B23_PRAGMA_VIOLATION".to_string()),
            ok: false,
            verdict: "REJECT".to_string(),
        };
    }

    let Some(steps) = payload.get("steps").and_then(Value::as_array) else {
        return F02CaseOutcome {
            canonical_output: None,
            case_id: case_id.to_string(),
            category: "b23_crash_trace".to_string(),
            digest_hex: None,
            error_code: Some("ERR_B23_INVALID_TRACE".to_string()),
            ok: false,
            verdict: "REJECT".to_string(),
        };
    };

    let mut reservations: BTreeMap<String, String> = BTreeMap::new();
    // idempotency_key -> (op, request_digest, receipt_digest)
    let mut idempotency_log: BTreeMap<String, (String, String, String)> = BTreeMap::new();
    let mut step_summaries: Vec<Value> = Vec::with_capacity(steps.len());
    let mut last_error: Option<&'static str> = None;

    for step in steps {
        let tx_id = step.get("tx_id").and_then(Value::as_str).unwrap_or("");
        let op = step
            .get("operation")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_uppercase();
        let idem_key = step
            .get("idempotency_key")
            .and_then(Value::as_str)
            .unwrap_or("");
        let req_digest = step
            .get("request_digest")
            .and_then(Value::as_str)
            .unwrap_or("");
        let pay_digest = step
            .get("payload_digest")
            .and_then(Value::as_str)
            .unwrap_or("");
        let injection = step
            .get("injection_point")
            .and_then(Value::as_str)
            .unwrap_or("NONE");

        // B23: consulta idempotency_log ANTES de inspecionar reservations.state
        if let Some((stored_op, stored_req, stored_receipt)) = idempotency_log.get(idem_key) {
            if stored_op == &op && stored_req == req_digest {
                let state = reservations
                    .get(tx_id)
                    .cloned()
                    .unwrap_or_else(|| "UNRESERVED".to_string());
                step_summaries.push(serde_json::json!({
                    "committed": true,
                    "error_code": Value::Null,
                    "final_state_q": state,
                    "idempotent_replay": true,
                    "operation": op,
                    "receipt_digest": stored_receipt,
                    "tx_id": tx_id,
                }));
                continue;
            } else {
                last_error = Some("ERR_IDEMPOTENCY_CONFLICT");
                let state = reservations
                    .get(tx_id)
                    .cloned()
                    .unwrap_or_else(|| "UNRESERVED".to_string());
                step_summaries.push(serde_json::json!({
                    "committed": false,
                    "error_code": "ERR_IDEMPOTENCY_CONFLICT",
                    "final_state_q": state,
                    "idempotent_replay": false,
                    "operation": op,
                    "receipt_digest": Value::Null,
                    "tx_id": tx_id,
                }));
                continue;
            }
        }

        let current_state = reservations
            .get(tx_id)
            .map(String::as_str)
            .unwrap_or("UNRESERVED");
        let next_state = match (current_state, op.as_str()) {
            ("UNRESERVED", "RESERVE") => Some("RESERVED"),
            ("RESERVED", "CONFIRM") => Some("CONFIRMED"),
            ("RESERVED", "ABANDON") => Some("ABANDONED"),
            _ => None,
        };

        let Some(target_state) = next_state else {
            last_error = Some("ERR_INVALID_STATE_TRANSITION");
            step_summaries.push(serde_json::json!({
                "committed": false,
                "error_code": "ERR_INVALID_STATE_TRANSITION",
                "final_state_q": current_state,
                "idempotent_replay": false,
                "operation": op,
                "receipt_digest": Value::Null,
                "tx_id": tx_id,
            }));
            continue;
        };

        // Simulação determinística de falha injetada
        if injection == "PRE_COMMIT" || injection == "MID_TX_ROLLBACK" {
            // Rollback atômico: nenhuma mutação persistida
            step_summaries.push(serde_json::json!({
                "committed": false,
                "error_code": format!("CRASH_INJECTED_{injection}"),
                "final_state_q": current_state,
                "idempotent_replay": false,
                "operation": op,
                "receipt_digest": Value::Null,
                "tx_id": tx_id,
            }));
            continue;
        }

        let receipt_preimage = format!(
            "AACA-F0.1:B23_RECEIPT:v1\x00{tx_id}|{op}|{idem_key}|{req_digest}|{pay_digest}|{target_state}"
        );
        let receipt_digest = sha256_hex(receipt_preimage.as_bytes());
        reservations.insert(tx_id.to_string(), target_state.to_string());
        idempotency_log.insert(
            idem_key.to_string(),
            (op.clone(), req_digest.to_string(), receipt_digest.clone()),
        );

        let error_code_val = if injection == "POST_COMMIT_PRE_RESPONSE" {
            Value::String("CRASH_INJECTED_POST_COMMIT_PRE_RESPONSE".to_string())
        } else {
            Value::Null
        };

        step_summaries.push(serde_json::json!({
            "committed": true,
            "error_code": error_code_val,
            "final_state_q": target_state,
            "idempotent_replay": false,
            "operation": op,
            "receipt_digest": if injection == "POST_COMMIT_PRE_RESPONSE" { Value::Null } else { Value::String(receipt_digest) },
            "tx_id": tx_id,
        }));
    }

    let summary = serde_json::json!({
        "final_states": reservations,
        "steps": step_summaries,
    });
    let Ok((jcs, digest)) = canonicalize_serde_value(&summary) else {
        return F02CaseOutcome {
            canonical_output: None,
            case_id: case_id.to_string(),
            category: "b23_crash_trace".to_string(),
            digest_hex: None,
            error_code: Some("ERR_B23_CANONICALIZATION".to_string()),
            ok: false,
            verdict: "REJECT".to_string(),
        };
    };

    if let Some(err) = last_error {
        F02CaseOutcome {
            canonical_output: Some(jcs),
            case_id: case_id.to_string(),
            category: "b23_crash_trace".to_string(),
            digest_hex: Some(digest),
            error_code: Some(err.to_string()),
            ok: false,
            verdict: "REJECT".to_string(),
        }
    } else {
        F02CaseOutcome {
            canonical_output: Some(jcs),
            case_id: case_id.to_string(),
            category: "b23_crash_trace".to_string(),
            digest_hex: Some(digest),
            error_code: None,
            ok: true,
            verdict: "PASS".to_string(),
        }
    }
}

fn eval_b24_causal(case_id: &str, payload: &Value) -> F02CaseOutcome {
    let intro = payload
        .get("introduced_index")
        .and_then(Value::as_i64)
        .unwrap_or(-1);
    let tree_size = payload
        .get("tree_size")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let resolved = payload.get("resolved_index").and_then(Value::as_i64);

    if tree_size <= 0 || intro < 0 || intro >= tree_size {
        return F02CaseOutcome {
            canonical_output: None,
            case_id: case_id.to_string(),
            category: "b24_causal".to_string(),
            digest_hex: None,
            error_code: Some("ERR_CAUSE_RESOLUTION_ORDER".to_string()),
            ok: false,
            verdict: "REJECT".to_string(),
        };
    }
    if let Some(res) = resolved {
        if res <= intro || res >= tree_size {
            return F02CaseOutcome {
                canonical_output: None,
                case_id: case_id.to_string(),
                category: "b24_causal".to_string(),
                digest_hex: None,
                error_code: Some("ERR_CAUSE_RESOLUTION_ORDER".to_string()),
                ok: false,
                verdict: "REJECT".to_string(),
            };
        }
    }
    let Ok((jcs, digest)) = canonicalize_serde_value(payload) else {
        return F02CaseOutcome {
            canonical_output: None,
            case_id: case_id.to_string(),
            category: "b24_causal".to_string(),
            digest_hex: None,
            error_code: Some("ERR_B22_P04_INVALID_JSON".to_string()),
            ok: false,
            verdict: "REJECT".to_string(),
        };
    };
    F02CaseOutcome {
        canonical_output: Some(jcs),
        case_id: case_id.to_string(),
        category: "b24_causal".to_string(),
        digest_hex: Some(digest),
        error_code: None,
        ok: true,
        verdict: "PASS".to_string(),
    }
}

fn eval_b26_preimage(case_id: &str, payload: &Value) -> F02CaseOutcome {
    let kind = payload.get("kind").and_then(Value::as_str).unwrap_or("");
    match kind {
        "result" => {
            let schema_version = payload
                .get("schema_version")
                .and_then(Value::as_u64)
                .unwrap_or(1) as u32;
            let algorithm_id = payload
                .get("algorithm_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            let tx_id = payload.get("tx_id").and_then(Value::as_str).unwrap_or("");
            let Some(input_sha) = payload
                .get("input_jcs_sha256")
                .and_then(Value::as_str)
                .and_then(decode_hex32)
            else {
                return F02CaseOutcome {
                    canonical_output: None,
                    case_id: case_id.to_string(),
                    category: "b26_preimage".to_string(),
                    digest_hex: None,
                    error_code: Some("ERR_B26_INVALID_DIGEST".to_string()),
                    ok: false,
                    verdict: "REJECT".to_string(),
                };
            };
            let outcome_status = payload
                .get("outcome_status")
                .and_then(Value::as_str)
                .unwrap_or("");
            let canonical_result_jcs = payload
                .get("canonical_result_jcs")
                .and_then(Value::as_str)
                .unwrap_or("");
            let framed = frame_result_digest_input(
                schema_version,
                algorithm_id,
                tx_id,
                &input_sha,
                outcome_status,
                canonical_result_jcs.as_bytes(),
            );
            F02CaseOutcome {
                canonical_output: None,
                case_id: case_id.to_string(),
                category: "b26_preimage".to_string(),
                digest_hex: Some(sha256_hex(&framed)),
                error_code: None,
                ok: true,
                verdict: "PASS".to_string(),
            }
        }
        "transition" => {
            let intro = payload
                .get("introduced_index")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let res = payload
                .get("resolved_index")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let prev_root = payload
                .get("prev_state_root")
                .and_then(Value::as_str)
                .and_then(decode_hex32);
            let res_digest = payload
                .get("result_digest")
                .and_then(Value::as_str)
                .and_then(decode_hex32);
            let (Some(pr), Some(rd)) = (prev_root, res_digest) else {
                return F02CaseOutcome {
                    canonical_output: None,
                    case_id: case_id.to_string(),
                    category: "b26_preimage".to_string(),
                    digest_hex: None,
                    error_code: Some("ERR_B26_INVALID_DIGEST".to_string()),
                    ok: false,
                    verdict: "REJECT".to_string(),
                };
            };
            let from_q = payload
                .get("from_state_q")
                .and_then(Value::as_str)
                .unwrap_or("");
            let to_q = payload
                .get("to_state_q")
                .and_then(Value::as_str)
                .unwrap_or("");
            let from_r = payload
                .get("from_state_r")
                .and_then(Value::as_str)
                .unwrap_or("");
            let to_r = payload
                .get("to_state_r")
                .and_then(Value::as_str)
                .unwrap_or("");
            let idem = payload
                .get("idempotency_key")
                .and_then(Value::as_str)
                .unwrap_or("");

            match frame_transition_digest_input(
                intro, res, &pr, &rd, from_q, to_q, from_r, to_r, idem,
            ) {
                Ok(framed) => F02CaseOutcome {
                    canonical_output: None,
                    case_id: case_id.to_string(),
                    category: "b26_preimage".to_string(),
                    digest_hex: Some(sha256_hex(&framed)),
                    error_code: None,
                    ok: true,
                    verdict: "PASS".to_string(),
                },
                Err(code) => F02CaseOutcome {
                    canonical_output: None,
                    case_id: case_id.to_string(),
                    category: "b26_preimage".to_string(),
                    digest_hex: None,
                    error_code: Some(code.to_string()),
                    ok: false,
                    verdict: "REJECT".to_string(),
                },
            }
        }
        _ => F02CaseOutcome {
            canonical_output: None,
            case_id: case_id.to_string(),
            category: "b26_preimage".to_string(),
            digest_hex: None,
            error_code: Some("ERR_B26_INVALID_KIND".to_string()),
            ok: false,
            verdict: "REJECT".to_string(),
        },
    }
}

fn eval_a3_mutation(case_id: &str, payload: &Value) -> F02CaseOutcome {
    let Some(manifest) = payload.get("manifest") else {
        return F02CaseOutcome {
            canonical_output: None,
            case_id: case_id.to_string(),
            category: "a3_mutation".to_string(),
            digest_hex: None,
            error_code: Some("ERR_A3_MISSING_MANIFEST".to_string()),
            ok: false,
            verdict: "REJECT".to_string(),
        };
    };

    let schema_ver = manifest
        .get("schema_version")
        .and_then(Value::as_str)
        .unwrap_or("");
    let algo_id = manifest
        .get("algorithm_id")
        .and_then(Value::as_str)
        .unwrap_or("");
    let baseline_digest = manifest
        .get("baseline_digest")
        .and_then(Value::as_str)
        .unwrap_or("");
    let claimed_manifest_sha = manifest
        .get("manifest_sha256")
        .and_then(Value::as_str)
        .unwrap_or("");
    let Some(reg_arr) = manifest.get("registered_mutants").and_then(Value::as_array) else {
        return F02CaseOutcome {
            canonical_output: None,
            case_id: case_id.to_string(),
            category: "a3_mutation".to_string(),
            digest_hex: None,
            error_code: Some("ERR_A3_INVALID_MUTANT_REGISTRY".to_string()),
            ok: false,
            verdict: "REJECT".to_string(),
        };
    };

    let reg_mutants: Vec<String> = reg_arr
        .iter()
        .filter_map(Value::as_str)
        .map(ToString::to_string)
        .collect();
    let expected_reg: Vec<String> = PREREGISTERED_A3_MUTANTS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    if schema_ver != "aaca.f0.evidence-manifest.v1"
        || algo_id != "A3"
        || !is_valid_hex64_lower(baseline_digest)
        || reg_mutants != expected_reg
    {
        return F02CaseOutcome {
            canonical_output: None,
            case_id: case_id.to_string(),
            category: "a3_mutation".to_string(),
            digest_hex: None,
            error_code: Some("ERR_A3_INVALID_MUTANT_REGISTRY".to_string()),
            ok: false,
            verdict: "REJECT".to_string(),
        };
    }

    let manifest_body = serde_json::json!({
        "algorithm_id": algo_id,
        "baseline_digest": baseline_digest,
        "registered_mutants": reg_mutants,
        "schema_version": schema_ver,
    });
    let Ok((_, computed_manifest_sha)) = canonicalize_serde_value(&manifest_body) else {
        return F02CaseOutcome {
            canonical_output: None,
            case_id: case_id.to_string(),
            category: "a3_mutation".to_string(),
            digest_hex: None,
            error_code: Some("ERR_A3_MANIFEST_DIGEST_MISMATCH".to_string()),
            ok: false,
            verdict: "REJECT".to_string(),
        };
    };
    if computed_manifest_sha != claimed_manifest_sha {
        return F02CaseOutcome {
            canonical_output: None,
            case_id: case_id.to_string(),
            category: "a3_mutation".to_string(),
            digest_hex: None,
            error_code: Some("ERR_A3_MANIFEST_DIGEST_MISMATCH".to_string()),
            ok: false,
            verdict: "REJECT".to_string(),
        };
    }

    let Some(results) = payload.get("results").and_then(Value::as_array) else {
        return F02CaseOutcome {
            canonical_output: None,
            case_id: case_id.to_string(),
            category: "a3_mutation".to_string(),
            digest_hex: None,
            error_code: Some("ERR_A3_MISSING_RESULTS".to_string()),
            ok: false,
            verdict: "REJECT".to_string(),
        };
    };

    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    for res in results {
        let r_schema = res
            .get("schema_version")
            .and_then(Value::as_str)
            .unwrap_or("");
        let r_manifest_sha = res
            .get("manifest_sha256")
            .and_then(Value::as_str)
            .unwrap_or("");
        let mutant_id = res.get("mutant_id").and_then(Value::as_str).unwrap_or("");
        let status = res.get("status").and_then(Value::as_str).unwrap_or("");

        if r_schema != "aaca.f0.mutation-result.v1" || r_manifest_sha != claimed_manifest_sha {
            return F02CaseOutcome {
                canonical_output: None,
                case_id: case_id.to_string(),
                category: "a3_mutation".to_string(),
                digest_hex: None,
                error_code: Some("ERR_A3_MANIFEST_BINDING_MISMATCH".to_string()),
                ok: false,
                verdict: "REJECT".to_string(),
            };
        }
        if !PREREGISTERED_A3_MUTANTS.contains(&mutant_id) {
            return F02CaseOutcome {
                canonical_output: None,
                case_id: case_id.to_string(),
                category: "a3_mutation".to_string(),
                digest_hex: None,
                error_code: Some("ERR_A3_UNREGISTERED_MUTANT".to_string()),
                ok: false,
                verdict: "REJECT".to_string(),
            };
        }
        if seen.contains_key(mutant_id) {
            return F02CaseOutcome {
                canonical_output: None,
                case_id: case_id.to_string(),
                category: "a3_mutation".to_string(),
                digest_hex: None,
                error_code: Some("ERR_A3_DUPLICATE_MUTANT_RESULT".to_string()),
                ok: false,
                verdict: "REJECT".to_string(),
            };
        }
        seen.insert(mutant_id.to_string(), status.to_string());
    }

    let mut incomplete_mutants: Vec<String> = Vec::new();
    let mut killed_count = 0usize;
    let mut survived_count = 0usize;
    let mut executed_count = 0usize;

    for mid in PREREGISTERED_A3_MUTANTS {
        match seen.get(mid).map(String::as_str) {
            Some("KILLED") => {
                executed_count += 1;
                killed_count += 1;
            }
            Some("SURVIVED") => {
                executed_count += 1;
                survived_count += 1;
            }
            Some("ERROR") => {
                executed_count += 1;
                incomplete_mutants.push(mid.to_string());
            }
            Some("NOT_RUN") | None | Some(_) => {
                incomplete_mutants.push(mid.to_string());
            }
        }
    }

    let verdict = if !incomplete_mutants.is_empty() {
        "INCOMPLETE"
    } else if survived_count > 0 {
        "FAILED"
    } else {
        "VERIFIED"
    };

    let report_body = serde_json::json!({
        "executed_count": executed_count,
        "incomplete_mutants": incomplete_mutants,
        "killed_count": killed_count,
        "manifest_sha256": claimed_manifest_sha,
        "registered_count": PREREGISTERED_A3_MUTANTS.len(),
        "schema_version": "aaca.f0.mutation-report.v1",
        "survived_count": survived_count,
        "verdict": verdict,
    });
    let Ok((jcs, report_sha)) = canonicalize_serde_value(&report_body) else {
        return F02CaseOutcome {
            canonical_output: None,
            case_id: case_id.to_string(),
            category: "a3_mutation".to_string(),
            digest_hex: None,
            error_code: Some("ERR_A3_REPORT_CANONICALIZATION".to_string()),
            ok: false,
            verdict: "REJECT".to_string(),
        };
    };

    let ok = verdict == "VERIFIED";
    let error_code = if ok {
        None
    } else {
        Some(format!("ERR_A3_MUTATION_{verdict}"))
    };
    F02CaseOutcome {
        canonical_output: Some(jcs),
        case_id: case_id.to_string(),
        category: "a3_mutation".to_string(),
        digest_hex: Some(report_sha),
        error_code,
        ok,
        verdict: verdict.to_string(),
    }
}

/// Executa o verificador independente em Rust sobre um lote de casos `TC-157..TC-210+`.
pub fn verify_f02_batch(cases: &[F02TestCase]) -> Result<F02BatchReport, &'static str> {
    let mut outcomes = Vec::with_capacity(cases.len());
    for case in cases {
        let outcome = match case.category.as_str() {
            "canonicalization" => eval_canonicalization(&case.case_id, &case.payload),
            "merkle" => eval_merkle(&case.case_id, &case.payload),
            "b23_crash_trace" => eval_b23_crash_trace(&case.case_id, &case.payload),
            "b24_causal" => eval_b24_causal(&case.case_id, &case.payload),
            "b26_preimage" => eval_b26_preimage(&case.case_id, &case.payload),
            "a3_mutation" => eval_a3_mutation(&case.case_id, &case.payload),
            _ => F02CaseOutcome {
                canonical_output: None,
                case_id: case.case_id.clone(),
                category: case.category.clone(),
                digest_hex: None,
                error_code: Some("ERR_F02_UNKNOWN_CATEGORY".to_string()),
                ok: false,
                verdict: "REJECT".to_string(),
            },
        };
        outcomes.push(outcome);
    }

    let report_value = serde_json::json!({
        "outcomes": outcomes,
        "schema_version": AACA_F02_SCHEMA_VERSION,
        "total_cases": outcomes.len(),
    });
    let (canonical_str, report_sha256) = canonicalize_serde_value(&report_value)?;
    Ok(F02BatchReport {
        total_cases: outcomes.len(),
        outcomes,
        canonical_report_bytes: canonical_str.into_bytes(),
        report_sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b27_jcs_utf16_order_nfc_and_negative_zero() {
        // NFD "e\u0301" normaliza para NFC "\u00e9"; U+10000 ordena antes de U+FF61 em UTF-16; -0.0 -> 0
        let raw = r#"{"｡_bmp":1.0,"𐀀_supp":-0.0,"cafe\u0301":42}"#;
        let (jcs, digest) =
            canonicalize_b27(raw.as_bytes(), None, CanonicalLimits::default()).expect("valid");
        assert_eq!(jcs, "{\"café\":42,\"𐀀_supp\":0,\"｡_bmp\":1}");
        assert_eq!(digest.len(), 64);
    }

    #[test]
    fn b22_rejects_post_nfc_duplicate_keys_and_unsafe_int() {
        let dup = "{\"caf\u{00e9}\":1,\"cafe\u{0301}\":2}";
        assert_eq!(
            canonicalize_b27(dup.as_bytes(), None, CanonicalLimits::default()),
            Err("ERR_B22_P03_DUPLICATE_KEY")
        );

        let unsafe_int = r#"{"n":9007199254740992}"#;
        assert_eq!(
            canonicalize_b27(unsafe_int.as_bytes(), None, CanonicalLimits::default()),
            Err("ERR_B22_P08_UNSAFE_INTEGER")
        );
    }

    #[test]
    fn b25_merkle_vector_9_matches_canonical_spec() {
        let leaf8 = merkle_hash_leaf(b"aaca-f01-leaf-8");
        assert_eq!(
            hex::encode(leaf8),
            "783f4244c98d4aa7ee6d97d79a623afb7cd46fc0d09e9eb5d31fdcd6d9fb0929"
        );
        let sibling =
            decode_hex32("1cf1e0d3500e3f8d1ca121079b897aca9300acc2d11e1c8832f1e4c349ce90b8")
                .unwrap();
        let root = merkle_reconstruct_iterative(&leaf8, 8, 9, &[sibling]).expect("valid root");
        assert_eq!(
            hex::encode(root),
            "269d76a7b41d32cf5b5b99dd40945e058eac3025d5fcdeb84373c47318741050"
        );
    }

    #[test]
    fn a3_mutation_partial_score_fails_closed_as_incomplete() {
        let manifest_body = serde_json::json!({
            "algorithm_id": "A3",
            "baseline_digest": "a".repeat(64),
            "registered_mutants": PREREGISTERED_A3_MUTANTS,
            "schema_version": "aaca.f0.evidence-manifest.v1",
        });
        let (_, msha) = canonicalize_serde_value(&manifest_body).unwrap();
        let results: Vec<Value> = PREREGISTERED_A3_MUTANTS[..6]
            .iter()
            .map(|mid| {
                serde_json::json!({
                    "failure_code": "KILLED",
                    "manifest_sha256": msha,
                    "mechanism_removed": "m",
                    "mutant_id": mid,
                    "schema_version": "aaca.f0.mutation-result.v1",
                    "status": "KILLED",
                })
            })
            .collect();
        let payload = serde_json::json!({
            "manifest": {
                "algorithm_id": "A3",
                "baseline_digest": "a".repeat(64),
                "manifest_sha256": msha,
                "registered_mutants": PREREGISTERED_A3_MUTANTS,
                "schema_version": "aaca.f0.evidence-manifest.v1",
            },
            "results": results,
        });
        let outcome = eval_a3_mutation("TC-207", &payload);
        assert!(!outcome.ok);
        assert_eq!(outcome.verdict, "INCOMPLETE");
        assert_eq!(
            outcome.error_code.as_deref(),
            Some("ERR_A3_MUTATION_INCOMPLETE")
        );
    }
}
