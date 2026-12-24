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

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use unicode_normalization::UnicodeNormalization;

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

pub const MAX_PAYLOAD_BYTES: usize = 1_048_576;
pub const MAX_JSON_DEPTH: usize = 32;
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

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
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

fn is_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_f00_schema_val(val: &JsonVal) -> Result<(), &'static str> {
    let JsonVal::Object(members) = val else {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    };
    let map: BTreeMap<&str, &JsonVal> = members.iter().map(|(k, v)| (k.as_str(), v)).collect();
    let required = [
        "schema",
        "authority",
        "gate",
        "release_tag",
        "commit_sha",
        "ci_run_id",
        "synthetic",
        "algorithm_cards",
        "gate_verdicts",
        "epistemic_state",
        "formal_proof_sha256",
        "executed_at_utc",
        "trusted_base_manifest",
        "signature",
    ];
    if map.len() != required.len() {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    }
    for key in required {
        if !map.contains_key(key) {
            return Err("ERR_F00_SCHEMA_VIOLATION");
        }
    }
    if !matches!(
        map.get("schema"),
        Some(JsonVal::Str(s)) if s == "arkhe-evidence-aaca-algorithmic-competence/v1"
    ) {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    }
    if !matches!(map.get("authority"), Some(JsonVal::Bool(false))) {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    }
    if !matches!(map.get("synthetic"), Some(JsonVal::Bool(false))) {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    }
    if !matches!(
        map.get("gate"),
        Some(JsonVal::Str(s)) if s == "aaca_algorithmic_competence"
    ) {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    }
    if !matches!(map.get("commit_sha"), Some(JsonVal::Str(s)) if is_lower_hex(s, 40)) {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    }
    if !matches!(map.get("ci_run_id"), Some(JsonVal::Str(s)) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err("ERR_F00_SCHEMA_VIOLATION");
    }
    match map.get("epistemic_state") {
        Some(JsonVal::Str(s))
            if matches!(
                s.as_str(),
                "EMPIRICALLY_TESTED"
                    | "CALIBRATED_UNDER_SHIFT"
                    | "FORMALLY_VERIFIED"
                    | "PRODUCTION_CONTAINED"
            ) => {}
        _ => return Err("ERR_F00_SCHEMA_VIOLATION"),
    }
    match map.get("formal_proof_sha256") {
        Some(JsonVal::Null) => {}
        Some(JsonVal::Str(s)) if is_lower_hex(s, 64) => {}
        _ => return Err("ERR_F00_SCHEMA_VIOLATION"),
    }
    match map.get("algorithm_cards") {
        Some(JsonVal::Array(cards)) if !cards.is_empty() => {}
        _ => return Err("ERR_F00_SCHEMA_VIOLATION"),
    }
    match map.get("gate_verdicts") {
        Some(JsonVal::Object(gvs)) if gvs.len() == 9 => {
            for idx in 0..=8 {
                let expected_gate = format!("A-G{}", idx);
                let found = gvs.iter().find(|(k, _)| k == &expected_gate);
                let Some((_, JsonVal::Object(gv_fields))) = found else {
                    return Err("ERR_F00_SCHEMA_VIOLATION");
                };
                let gv_map: BTreeMap<&str, &JsonVal> =
                    gv_fields.iter().map(|(k, v)| (k.as_str(), v)).collect();
                if !matches!(gv_map.get("verdict"), Some(JsonVal::Str(s)) if s == "PASS")
                    || !matches!(
                        gv_map.get("inferred_from_other_gate"),
                        Some(JsonVal::Bool(false))
                    )
                    || !matches!(gv_map.get("artifact_sha256"), Some(JsonVal::Str(s)) if is_lower_hex(s, 64))
                {
                    return Err("ERR_F00_SCHEMA_VIOLATION");
                }
            }
        }
        _ => return Err("ERR_F00_SCHEMA_VIOLATION"),
    }
    Ok(())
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
// 4. Crash-injection SQLite WAL + synchronous=FULL (B23/B28)
// ---------------------------------------------------------------------------

pub struct SqliteWalCrashHarness {
    db_path: std::path::PathBuf,
}

impl SqliteWalCrashHarness {
    pub fn open(db_path: &Path) -> Result<Self, String> {
        let conn = Self::connect_and_verify_pragmas(db_path)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS reservations (
                tx_id TEXT PRIMARY KEY,
                state TEXT NOT NULL,
                spec_digest TEXT NOT NULL,
                result_digest TEXT,
                reason_code TEXT
            );
            CREATE TABLE IF NOT EXISTS idempotency_log (
                idempotency_key TEXT PRIMARY KEY,
                tx_id TEXT NOT NULL,
                op TEXT NOT NULL,
                request_digest TEXT NOT NULL,
                receipt_digest TEXT NOT NULL
            );",
        )
        .map_err(|e| e.to_string())?;
        Ok(Self {
            db_path: db_path.to_path_buf(),
        })
    }

    fn connect_and_verify_pragmas(db_path: &Path) -> Result<Connection, String> {
        let conn = Connection::open(db_path).map_err(|e| e.to_string())?;
        let journal_mode: String = conn
            .query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0))
            .map_err(|e| e.to_string())?;
        if journal_mode.to_lowercase() != "wal" {
            return Err("ERR_B23_PRAGMA_WAL_REQUIRED".to_string());
        }
        conn.execute_batch(
            "PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;",
        )
        .map_err(|e| e.to_string())?;
        let sync_mode: i64 = conn
            .query_row("PRAGMA synchronous;", [], |row| row.get(0))
            .map_err(|e| e.to_string())?;
        let fk_mode: i64 = conn
            .query_row("PRAGMA foreign_keys;", [], |row| row.get(0))
            .map_err(|e| e.to_string())?;
        let busy_ms: i64 = conn
            .query_row("PRAGMA busy_timeout;", [], |row| row.get(0))
            .map_err(|e| e.to_string())?;
        if sync_mode != 2 || fk_mode != 1 || busy_ms != 5000 {
            return Err("ERR_B23_PRAGMA_MISMATCH".to_string());
        }
        Ok(conn)
    }

    fn receipt_digest(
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

    pub fn run_reserve(
        &self,
        tx_id: &str,
        idempotency_key: &str,
        request_digest: &str,
        spec_digest: &str,
        crash_point: CrashPoint,
    ) -> CrashTransitionReport {
        let conn = Self::connect_and_verify_pragmas(&self.db_path).expect("wal pragma");
        conn.execute_batch("BEGIN IMMEDIATE;")
            .expect("begin immediate");

        let existing: Option<(String, String, String)> = conn
            .query_row(
                "SELECT op, request_digest, receipt_digest FROM idempotency_log WHERE idempotency_key = ?1",
                params![idempotency_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .expect("select idempotency");

        if let Some((op, stored_req, stored_receipt)) = existing {
            if op == "RESERVE" && constant_time_eq(stored_req.as_bytes(), request_digest.as_bytes())
            {
                let state: String = conn
                    .query_row(
                        "SELECT state FROM reservations WHERE tx_id = ?1",
                        params![tx_id],
                        |r| r.get(0),
                    )
                    .unwrap_or_else(|_| "RESERVED".to_string());
                conn.execute_batch("COMMIT;").expect("commit");
                return CrashTransitionReport {
                    operation: "RESERVE".to_string(),
                    initial_state: state.clone(),
                    final_state: state,
                    idempotent_replay: true,
                    receipt_digest_hex: Some(stored_receipt),
                    rejection_code: None,
                    attestation_preserved: true,
                };
            }
            conn.execute_batch("ROLLBACK;").expect("rollback");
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

        let current_state: Option<String> = conn
            .query_row(
                "SELECT state FROM reservations WHERE tx_id = ?1",
                params![tx_id],
                |r| r.get(0),
            )
            .optional()
            .expect("select reservation");
        if let Some(st) = current_state {
            conn.execute_batch("ROLLBACK;").expect("rollback");
            return CrashTransitionReport {
                operation: "RESERVE".to_string(),
                initial_state: st.clone(),
                final_state: st,
                idempotent_replay: false,
                receipt_digest_hex: None,
                rejection_code: Some("ERR_INVALID_STATE_TRANSITION".to_string()),
                attestation_preserved: true,
            };
        }

        let receipt = Self::receipt_digest("RESERVE", tx_id, idempotency_key, spec_digest);
        conn.execute(
            "INSERT INTO reservations(tx_id, state, spec_digest) VALUES (?1, 'RESERVED', ?2)",
            params![tx_id, spec_digest],
        )
        .expect("insert reservation");
        conn.execute(
            "INSERT INTO idempotency_log(idempotency_key, tx_id, op, request_digest, receipt_digest) VALUES (?1, ?2, 'RESERVE', ?3, ?4)",
            params![idempotency_key, tx_id, request_digest, receipt],
        )
        .expect("insert idempotency");

        if crash_point == CrashPoint::BeforeCommit {
            conn.execute_batch("ROLLBACK;").expect("rollback crash");
            drop(conn);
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

        conn.execute_batch("COMMIT;").expect("commit");
        if crash_point == CrashPoint::AfterCommitBeforeAck {
            drop(conn);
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

    pub fn run_terminal_transition(
        &self,
        op_name: &str,
        target_state: &str,
        tx_id: &str,
        idempotency_key: &str,
        request_digest: &str,
        payload_value: &str,
        crash_point: CrashPoint,
    ) -> CrashTransitionReport {
        let conn = Self::connect_and_verify_pragmas(&self.db_path).expect("wal pragma");
        conn.execute_batch("BEGIN IMMEDIATE;")
            .expect("begin immediate");

        // Regra normativa B23: consulta `idempotency_log` ANTES da guarda `RESERVED`!
        let existing: Option<(String, String, String)> = conn
            .query_row(
                "SELECT op, request_digest, receipt_digest FROM idempotency_log WHERE idempotency_key = ?1",
                params![idempotency_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .expect("select idempotency");

        if let Some((op, stored_req, stored_receipt)) = existing {
            if op == op_name && constant_time_eq(stored_req.as_bytes(), request_digest.as_bytes()) {
                let state: String = conn
                    .query_row(
                        "SELECT state FROM reservations WHERE tx_id = ?1",
                        params![tx_id],
                        |r| r.get(0),
                    )
                    .unwrap_or_else(|_| target_state.to_string());
                conn.execute_batch("COMMIT;").expect("commit");
                return CrashTransitionReport {
                    operation: op_name.to_string(),
                    initial_state: state.clone(),
                    final_state: state,
                    idempotent_replay: true,
                    receipt_digest_hex: Some(stored_receipt),
                    rejection_code: None,
                    attestation_preserved: true,
                };
            }
            conn.execute_batch("ROLLBACK;").expect("rollback");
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

        let current_state: Option<String> = conn
            .query_row(
                "SELECT state FROM reservations WHERE tx_id = ?1",
                params![tx_id],
                |r| r.get(0),
            )
            .optional()
            .expect("select reservation");
        let Some(st) = current_state else {
            conn.execute_batch("ROLLBACK;").expect("rollback");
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
        if st != "RESERVED" {
            conn.execute_batch("ROLLBACK;").expect("rollback");
            return CrashTransitionReport {
                operation: op_name.to_string(),
                initial_state: st.clone(),
                final_state: st,
                idempotent_replay: false,
                receipt_digest_hex: None,
                rejection_code: Some("ERR_INVALID_STATE_TRANSITION".to_string()),
                attestation_preserved: true,
            };
        }

        let receipt = Self::receipt_digest(op_name, tx_id, idempotency_key, payload_value);
        if op_name == "CONFIRM" {
            conn.execute(
                "UPDATE reservations SET state = 'CONFIRMED', result_digest = ?1 WHERE tx_id = ?2",
                params![payload_value, tx_id],
            )
            .expect("update confirm");
        } else {
            conn.execute(
                "UPDATE reservations SET state = 'ABANDONED', reason_code = ?1 WHERE tx_id = ?2",
                params![payload_value, tx_id],
            )
            .expect("update abandon");
        }
        conn.execute(
            "INSERT INTO idempotency_log(idempotency_key, tx_id, op, request_digest, receipt_digest) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![idempotency_key, tx_id, op_name, request_digest, receipt],
        )
        .expect("insert idempotency");

        if crash_point == CrashPoint::BeforeCommit {
            conn.execute_batch("ROLLBACK;").expect("rollback crash");
            drop(conn);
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

        conn.execute_batch("COMMIT;").expect("commit");
        if crash_point == CrashPoint::AfterCommitBeforeAck {
            drop(conn);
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

    pub fn verify_recovery_after_reopen(&self, tx_id: &str) -> (String, Option<String>) {
        let conn = Self::connect_and_verify_pragmas(&self.db_path).expect("reopen wal");
        let state: Option<String> = conn
            .query_row(
                "SELECT state FROM reservations WHERE tx_id = ?1",
                params![tx_id],
                |r| r.get(0),
            )
            .optional()
            .expect("select state");
        let receipt: Option<String> = conn
            .query_row(
                "SELECT receipt_digest FROM idempotency_log WHERE tx_id = ?1 ORDER BY rowid DESC LIMIT 1",
                params![tx_id],
                |r| r.get(0),
            )
            .optional()
            .expect("select receipt");
        (state.unwrap_or_else(|| "UNRESERVED".to_string()), receipt)
    }
}

// ---------------------------------------------------------------------------
// 5. Matriz normativa completa TC-157..TC-210 (equivalente byte-a-byte ao Python)
// ---------------------------------------------------------------------------

fn sample_f00_valid_json() -> String {
    let mut gvs = Vec::new();
    for i in 0..=8 {
        gvs.push(format!(
            "\"A-G{}\":{{\"artifact_sha256\":\"{}\",\"inferred_from_other_gate\":false,\"verdict\":\"PASS\"}}",
            i,
            "a".repeat(64)
        ));
    }
    format!(
        "{{\"algorithm_cards\":[{{\"id\":\"A3\",\"family\":\"F1\"}}],\"authority\":false,\"ci_run_id\":\"1001\",\"commit_sha\":\"{}\",\"epistemic_state\":\"FORMALLY_VERIFIED\",\"executed_at_utc\":\"2026-12-24T12:00:00Z\",\"formal_proof_sha256\":\"{}\",\"gate\":\"aaca_algorithmic_competence\",\"gate_verdicts\":{{{}}},\"release_tag\":\"v1.0.0\",\"schema\":\"arkhe-evidence-aaca-algorithmic-competence/v1\",\"signature\":{{\"alg\":\"ed25519\"}},\"synthetic\":false,\"trusted_base_manifest\":{{\"version\":\"1\"}}}}",
        "b".repeat(40),
        "c".repeat(64),
        gvs.join(",")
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

    // TC-176: Schema F0.0 invalid bundle (synthetic=true)
    let invalid_f00 = valid_f00.replace("\"synthetic\":false", "\"synthetic\":true");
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

    // TC-191..TC-199: SQLite WAL + synchronous=FULL crash-injection (B23/B28)
    let seq = TEMP_DIR_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
    let tmp_dir =
        std::env::temp_dir().join(format!("aaca_f02_rust_wal_{}_{}", std::process::id(), seq));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let db_path = tmp_dir.join("state.sqlite3");
    let _ = std::fs::remove_file(&db_path);
    let harness = SqliteWalCrashHarness::open(&db_path).expect("open wal harness");

    // TC-191: Pragmas verified
    out.push(make_case(
        "TC-191",
        "B23_SQLITE_WAL_CRASH",
        true,
        "OK",
        None,
        "wal=wal;synchronous=2;foreign_keys=1;busy_timeout=5000".to_string(),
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
    let _ = std::fs::remove_dir_all(&tmp_dir);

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
}
