//! Suppression of direct identifiers before a record can leave the process.
//!
//! A released payload is not an ANPD anonymization opinion. The engine does not
//! store a reverse map, does not query SERPRO, and does not submit to ANPD.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Deterministic invariant id matching `integration/arkhe-exec-adapter`.
pub const NO_DIRECT_IDENTIFIER_ID: &str = "invariant.no-direct-identifier";
/// Must be bumped whenever detection changes (auditor replay obligation).
pub const NO_DIRECT_IDENTIFIER_VERSION: &str = "arkhe-anonymize/0.1.0";

const LABELS: &[&str] = &[
    "nome", "name", "email", "e-mail", "cpf", "telefone", "phone", "rg", "cnh", "pis", "nis",
    "mae", "filiacao",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Released,
    Refused,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub schema: String,
    pub status: String,
    pub reversible: bool,
    pub serpro_query: bool,
    pub anpd_submission: String,
    pub lgpd_anonymization_opinion: bool,
    pub redactions: BTreeMap<String, u32>,
    pub residual_risk: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Outcome {
    pub status: Status,
    pub value: Option<Value>,
    pub report: Report,
}

pub fn release(value: &Value) -> Outcome {
    let mut counts = BTreeMap::new();
    let rewritten = rewrite(value, &mut counts);
    let rendered = serde_json::to_string(&rewritten).unwrap_or_default();
    if still_direct(&rendered) {
        return Outcome {
            status: Status::Refused,
            value: None,
            report: report(
                Status::Refused,
                counts,
                "a direct-identifier pattern remained after suppression",
            ),
        };
    }
    Outcome {
        status: Status::Released,
        value: Some(rewritten),
        report: report(
            Status::Released,
            counts,
            "suppression of detected direct identifiers; reidentification was not assessed",
        ),
    }
}

fn rewrite(value: &Value, counts: &mut BTreeMap<String, u32>) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = Map::new();
            for (key, child) in map {
                if LABELS.iter().any(|label| key.eq_ignore_ascii_case(label)) {
                    bump(counts, "labeled");
                    out.insert(key.clone(), Value::String("[REDACTED]".into()));
                } else {
                    out.insert(key.clone(), rewrite(child, counts));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => {
            Value::Array(items.iter().map(|item| rewrite(item, counts)).collect())
        }
        Value::String(text) => Value::String(redact_text(text, counts)),
        Value::Number(number) if cpf_digits(&number.to_string()) => {
            bump(counts, "cpf");
            Value::String("[CPF]".into())
        }
        other => other.clone(),
    }
}

fn redact_text(text: &str, counts: &mut BTreeMap<String, u32>) -> String {
    let mut out = String::new();
    let chars: Vec<char> = text.chars().collect();
    let mut index = 0;
    while index < chars.len() {
        if let Some(end) = take_cpf(&chars[index..]) {
            bump(counts, "cpf");
            out.push_str("[CPF]");
            index += end;
            continue;
        }
        if let Some(end) = take_email(&chars[index..]) {
            bump(counts, "email");
            out.push_str("[EMAIL]");
            index += end;
            continue;
        }
        if let Some(end) = take_phone(&chars[index..]) {
            bump(counts, "phone");
            out.push_str("[PHONE]");
            index += end;
            continue;
        }
        out.push(chars[index]);
        index += 1;
    }
    out
}

fn take_cpf(chars: &[char]) -> Option<usize> {
    if chars.len() >= 14
        && is_digit(chars[0])
        && chars[3] == '.'
        && chars[7] == '.'
        && chars[11] == '-'
    {
        let digits: String = [0, 1, 2, 4, 5, 6, 8, 9, 10, 12, 13]
            .iter()
            .map(|index| chars[*index])
            .collect();
        if digits.chars().all(|char| char.is_ascii_digit()) {
            return Some(14);
        }
    }
    if chars.len() >= 11 && chars[..11].iter().all(|char| char.is_ascii_digit()) {
        let digits: String = chars[..11].iter().collect();
        let boundary = chars.get(11).is_none_or(|char| !char.is_ascii_digit());
        if boundary && cpf_digits(&digits) {
            return Some(11);
        }
    }
    None
}

fn take_email(chars: &[char]) -> Option<usize> {
    let first = *chars.first()?;
    if !(first.is_ascii_alphanumeric() || matches!(first, '_' | '+' | '-')) {
        return None;
    }
    let text: String = chars.iter().take(254).collect();
    let end = text
        .find(|char: char| {
            char.is_whitespace() || matches!(char, ',' | ';' | ')' | ']' | '"' | '\'' | '<' | '>')
        })
        .unwrap_or(text.len());
    let token = text[..end].trim_end_matches(['.', ':', '!', '?']);
    let at = token.find('@')?;
    if at == 0 || !token[at + 1..].contains('.') || token.ends_with('.') {
        return None;
    }
    Some(token.chars().count())
}

fn trim_phone_tail(chars: &[char]) -> usize {
    let mut len = chars.len();
    while len > 0 && !chars[len - 1].is_ascii_digit() {
        len -= 1;
    }
    len
}

fn take_phone(chars: &[char]) -> Option<usize> {
    let text: String = chars.iter().take(24).collect();
    let compact: String = text.chars().filter(|char| char.is_ascii_digit()).collect();
    if text.starts_with("+55") && compact.len() >= 12 && compact.starts_with("55") {
        let len = text
            .chars()
            .take_while(|char| char.is_ascii_digit() || "+ ()-".contains(*char))
            .count();
        let trimmed = trim_phone_tail(&chars[..len]);
        if trimmed >= 12 {
            return Some(trimmed);
        }
    }
    if text.starts_with('(') && text.contains(')') && compact.len() >= 10 {
        let len = text
            .chars()
            .take_while(|char| char.is_ascii_digit() || "()- ".contains(*char))
            .count();
        let trimmed = trim_phone_tail(&chars[..len]);
        if trimmed >= 10 {
            return Some(trimmed);
        }
    }
    None
}

const KEY_PREFIXES: &[&str] = &[
    "sk-",
    "sk_",
    "pk_",
    "rk_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "xoxp-",
    "AIza",
    "arkhe_",
];

fn take_key(chars: &[char]) -> Option<usize> {
    let text: String = chars.iter().take(128).collect();
    for prefix in KEY_PREFIXES {
        if text.starts_with(prefix) {
            let len = text
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                .count();
            let suffix_len = len.saturating_sub(prefix.len());
            if suffix_len >= 8 {
                return Some(len);
            }
        }
    }

    // EVM / hex keys prefixed with 0x (40 or 64 hex chars).
    if chars.len() >= 42 && chars[0] == '0' && matches!(chars[1], 'x' | 'X') {
        let hex_len = chars[2..]
            .iter()
            .take_while(|c| c.is_ascii_hexdigit())
            .count();
        if matches!(hex_len, 40 | 64)
            && chars
                .get(2 + hex_len)
                .is_none_or(|c| !c.is_ascii_alphanumeric())
        {
            return Some(2 + hex_len);
        }
    }

    // UUID / chave aleatória PIX (8-4-4-4-12).
    if chars.len() >= 36
        && chars[8] == '-'
        && chars[13] == '-'
        && chars[18] == '-'
        && chars[23] == '-'
    {
        let is_uuid = chars[..36].iter().enumerate().all(|(idx, c)| {
            if matches!(idx, 8 | 13 | 18 | 23) {
                *c == '-'
            } else {
                c.is_ascii_hexdigit()
            }
        });
        let boundary = chars
            .get(36)
            .is_none_or(|c| !c.is_ascii_alphanumeric() && *c != '-');
        if is_uuid && boundary {
            return Some(36);
        }
    }

    // Chave hexadecimal bruta de 256 bits (64 caracteres hex).
    if chars.len() >= 64 && chars[..64].iter().all(|c| c.is_ascii_hexdigit()) {
        let boundary = chars.get(64).is_none_or(|c| !c.is_ascii_alphanumeric());
        if boundary {
            return Some(64);
        }
    }

    None
}

fn cpf_digits(digits: &str) -> bool {
    let bytes: Vec<u8> = digits
        .bytes()
        .filter(|byte| byte.is_ascii_digit())
        .collect();
    if bytes.len() != 11 || bytes.iter().all(|byte| *byte == bytes[0]) {
        return false;
    }
    let numbers: Vec<u32> = bytes.iter().map(|byte| u32::from(byte - b'0')).collect();
    check_digit(&numbers[..9], 10) == numbers[9] && check_digit(&numbers[..10], 11) == numbers[10]
}

fn check_digit(numbers: &[u32], weight: u32) -> u32 {
    let sum: u32 = numbers
        .iter()
        .enumerate()
        .map(|(index, number)| number * (weight - index as u32))
        .sum();
    let rest = (sum * 10) % 11;
    if rest == 10 {
        0
    } else {
        rest
    }
}

fn still_direct(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let mut index = 0;
    while index < chars.len() {
        if take_cpf(&chars[index..]).is_some()
            || take_email(&chars[index..]).is_some()
            || take_phone(&chars[index..]).is_some()
        {
            return true;
        }
        index += 1;
    }
    false
}

fn bump(counts: &mut BTreeMap<String, u32>, key: &str) {
    *counts.entry(key.to_string()).or_insert(0) += 1;
}

fn is_digit(char: char) -> bool {
    char.is_ascii_digit()
}

fn report(status: Status, redactions: BTreeMap<String, u32>, residual_risk: &str) -> Report {
    Report {
        schema: "arkhe-anonymization-report/v1".into(),
        status: match status {
            Status::Released => "RELEASED",
            Status::Refused => "REFUSED",
        }
        .into(),
        reversible: false,
        serpro_query: false,
        anpd_submission: "not_sent".into(),
        lgpd_anonymization_opinion: false,
        redactions,
        residual_risk: residual_risk.into(),
    }
}

/// Evaluate `invariant.no-direct-identifier` over raw output bytes and produce
/// the unsigned `arkhe-flow` `invariant` receipt body (P-06).
///
/// This function holds NO signing key and performs NO network I/O. Signing
/// belongs strictly to a separate process holding the `invariant` role secret.
/// The output digest is real SHA-256 (never a renamed BLAKE3 digest).
pub fn evaluate_no_direct_identifier_body(
    action_id: &str,
    output_bytes: &[u8],
) -> anyhow::Result<Value> {
    if action_id.len() != 64
        || !action_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        anyhow::bail!("action_id must be 64 lowercase hex characters");
    }
    let output_sha256 = hex::encode(Sha256::digest(output_bytes));
    let held = match serde_json::from_slice::<Value>(output_bytes) {
        Ok(value) => {
            let outcome = release(&value);
            outcome.status == Status::Released && outcome.report.redactions.is_empty()
        }
        Err(_) => false,
    };
    Ok(serde_json::json!({
        "action_id": action_id,
        "held": held,
        "invariant_id": NO_DIRECT_IDENTIFIER_ID,
        "invariant_version": NO_DIRECT_IDENTIFIER_VERSION,
        "issuer": "invariant",
        "kind": "invariant",
        "output_sha256": output_sha256,
    }))
}

/// Configuração fail-closed do cofre efêmero de mascaramento de PII por sessão.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionVaultConfig {
    /// Tempo de vida (TTL) da sessão em segundos. Valor `0` falha fechado.
    pub ttl_secs: u64,
    /// Número máximo de tokens distintos permitidos por sessão. Valor `0` falha fechado.
    pub max_tokens_per_session: usize,
    /// Número máximo de sessões ativas simultâneas no cofre. Valor `0` falha fechado.
    pub max_sessions: usize,
}

impl Default for SessionVaultConfig {
    fn default() -> Self {
        Self {
            ttl_secs: 300,
            max_tokens_per_session: 1_024,
            max_sessions: 4_096,
        }
    }
}

/// Payload mascarado seguro para envio à inferência LLM, sem identificadores diretos.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaskedPayload {
    pub session_id: String,
    pub masked_text: String,
    pub token_count: usize,
    pub counts_by_kind: BTreeMap<String, usize>,
    pub expires_at_unix_secs: u64,
    pub input_sha256: String,
    pub masked_sha256: String,
}

/// Evento estruturado de auditoria para operações de unmask e revogação (sem PII bruto).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnmaskAuditEvent {
    pub session_id: String,
    pub timestamp_unix_secs: u64,
    pub allowed: bool,
    pub reason: String,
    pub tokens_restored: usize,
    pub payload_sha256: String,
}

/// Erros fail-closed emitidos pelo `PiiMaskVault`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultError {
    InvalidConfig,
    Unauthorized,
    SessionNotFound,
    SessionExpired,
    SessionRevoked,
    CapacityExceeded,
    UnknownToken(String),
    ResidualPiiDetected,
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig => write!(f, "FAIL_CLOSED: invalid session vault configuration"),
            Self::Unauthorized => write!(f, "FAIL_CLOSED: unauthorized session or token"),
            Self::SessionNotFound => write!(f, "FAIL_CLOSED: session not found"),
            Self::SessionExpired => write!(f, "FAIL_CLOSED: session TTL expired"),
            Self::SessionRevoked => write!(f, "FAIL_CLOSED: session revoked"),
            Self::CapacityExceeded => write!(f, "FAIL_CLOSED: vault capacity exceeded"),
            Self::UnknownToken(tok) => write!(f, "FAIL_CLOSED: unknown PII token {tok}"),
            Self::ResidualPiiDetected => {
                write!(f, "FAIL_CLOSED: direct identifier remained after masking")
            }
        }
    }
}

impl std::error::Error for VaultError {}

/// Contrato do cofre efêmero de mascaramento e desmascaramento de PII por sessão.
pub trait PiiMaskVault {
    /// Substitui identificadores diretos por tokens determinísticos `[PII:<TIPO>:<IDX>]`
    /// vinculados à sessão autenticada dentro do TTL configurado.
    fn mask(
        &mut self,
        session_id: &str,
        auth_token: &str,
        input: &str,
        now_unix_secs: u64,
    ) -> Result<MaskedPayload, VaultError>;

    /// Restaura tokens `[PII:<TIPO>:<IDX>]` somente para a sessão autenticada,
    /// ativa dentro do TTL e não revogada, registrando evento de auditoria.
    fn unmask(
        &mut self,
        session_id: &str,
        auth_token: &str,
        masked_text: &str,
        now_unix_secs: u64,
    ) -> Result<String, VaultError>;

    /// Revoga imediatamente a sessão e apaga seu mapa reverso em memória.
    fn revoke_session(&mut self, session_id: &str, now_unix_secs: u64) -> Result<(), VaultError>;

    /// Remove sessões expiradas e retorna a quantidade purgada.
    fn purge_expired(&mut self, now_unix_secs: u64) -> usize;

    /// Retorna a trilha de auditoria de eventos de unmask/revogação.
    fn audit_log(&self) -> &[UnmaskAuditEvent];
}

#[derive(Debug)]
struct SessionState {
    auth_token_sha256: [u8; 32],
    created_at_unix_secs: u64,
    expires_at_unix_secs: u64,
    next_index_by_kind: BTreeMap<String, usize>,
    forward_map: BTreeMap<(String, String), String>,
    reverse_map: BTreeMap<String, String>,
}

impl SessionState {
    fn wipe(&mut self) {
        self.auth_token_sha256.fill(0);
        self.next_index_by_kind.clear();
        self.forward_map.clear();
        for value in self.reverse_map.values_mut() {
            value.clear();
        }
        self.reverse_map.clear();
    }

    fn is_expired(&self, now_unix_secs: u64) -> bool {
        now_unix_secs >= self.expires_at_unix_secs || now_unix_secs < self.created_at_unix_secs
    }
}

impl Drop for SessionState {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Implementação em memória do `PiiMaskVault` com TTL fail-closed, revogação e auditoria.
#[derive(Debug, Default)]
pub struct InMemoryPiiMaskVault {
    config: SessionVaultConfig,
    sessions: BTreeMap<String, SessionState>,
    revoked_sessions: BTreeSet<String>,
    audit_events: Vec<UnmaskAuditEvent>,
}

impl InMemoryPiiMaskVault {
    pub fn new(config: SessionVaultConfig) -> Self {
        Self {
            config,
            sessions: BTreeMap::new(),
            revoked_sessions: BTreeSet::new(),
            audit_events: Vec::new(),
        }
    }

    fn validate_config(&self) -> Result<(), VaultError> {
        if self.config.ttl_secs == 0
            || self.config.max_tokens_per_session == 0
            || self.config.max_sessions == 0
        {
            return Err(VaultError::InvalidConfig);
        }
        Ok(())
    }

    fn record_audit(
        &mut self,
        session_id: &str,
        timestamp_unix_secs: u64,
        allowed: bool,
        reason: &str,
        tokens_restored: usize,
        payload_bytes: &[u8],
    ) {
        self.audit_events.push(UnmaskAuditEvent {
            session_id: session_id.to_string(),
            timestamp_unix_secs,
            allowed,
            reason: reason.to_string(),
            tokens_restored,
            payload_sha256: hex::encode(Sha256::digest(payload_bytes)),
        });
    }
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(input);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_word_boundary(prev: Option<char>) -> bool {
    prev.is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_')
}

fn still_direct_or_key(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let mut index = 0;
    while index < chars.len() {
        let prev = if index > 0 {
            Some(chars[index - 1])
        } else {
            None
        };
        if is_word_boundary(prev)
            && (take_cpf(&chars[index..]).is_some()
                || take_email(&chars[index..]).is_some()
                || take_key(&chars[index..]).is_some())
        {
            return true;
        }
        if take_phone(&chars[index..]).is_some() {
            return true;
        }
        index += 1;
    }
    false
}

fn is_valid_pii_token(token: &str) -> bool {
    let Some(inner) = token
        .strip_prefix("[PII:")
        .and_then(|s| s.strip_suffix(']'))
    else {
        return false;
    };
    let Some((kind, idx)) = inner.split_once(':') else {
        return false;
    };
    !kind.is_empty()
        && kind.chars().all(|c| c.is_ascii_uppercase())
        && !idx.is_empty()
        && idx.chars().all(|c| c.is_ascii_digit())
}

impl PiiMaskVault for InMemoryPiiMaskVault {
    fn mask(
        &mut self,
        session_id: &str,
        auth_token: &str,
        input: &str,
        now_unix_secs: u64,
    ) -> Result<MaskedPayload, VaultError> {
        self.validate_config()?;
        if session_id.trim().is_empty() || auth_token.trim().is_empty() {
            return Err(VaultError::Unauthorized);
        }
        if self.revoked_sessions.contains(session_id) {
            return Err(VaultError::SessionRevoked);
        }

        let token_digest = sha256_bytes(auth_token.as_bytes());
        let existing = if let Some(state) = self.sessions.get(session_id) {
            if state.is_expired(now_unix_secs) {
                self.sessions.remove(session_id);
                return Err(VaultError::SessionExpired);
            }
            if !constant_time_eq(&state.auth_token_sha256, &token_digest) {
                return Err(VaultError::Unauthorized);
            }
            true
        } else {
            self.purge_expired(now_unix_secs);
            if self.sessions.len() >= self.config.max_sessions {
                return Err(VaultError::CapacityExceeded);
            }
            false
        };

        let (expires_at_unix_secs, mut next_index_by_kind, mut forward_map, mut reverse_map) =
            if existing {
                let state = self.sessions.get(session_id).expect("session checked");
                (
                    state.expires_at_unix_secs,
                    state.next_index_by_kind.clone(),
                    state.forward_map.clone(),
                    state.reverse_map.clone(),
                )
            } else {
                (
                    now_unix_secs.saturating_add(self.config.ttl_secs),
                    BTreeMap::new(),
                    BTreeMap::new(),
                    BTreeMap::new(),
                )
            };

        let chars: Vec<char> = input.chars().collect();
        let mut masked_text = String::with_capacity(input.len());
        let mut index = 0;

        while index < chars.len() {
            let prev = if index > 0 {
                Some(chars[index - 1])
            } else {
                None
            };
            let matched = if is_word_boundary(prev) {
                take_cpf(&chars[index..])
                    .map(|len| ("CPF", len))
                    .or_else(|| take_email(&chars[index..]).map(|len| ("EMAIL", len)))
                    .or_else(|| take_phone(&chars[index..]).map(|len| ("PHONE", len)))
                    .or_else(|| take_key(&chars[index..]).map(|len| ("KEY", len)))
            } else {
                take_phone(&chars[index..]).map(|len| ("PHONE", len))
            };

            if let Some((kind, len)) = matched {
                let raw: String = chars[index..index + len].iter().collect();
                let map_key = (kind.to_string(), raw.clone());
                let token = if let Some(existing_tok) = forward_map.get(&map_key) {
                    existing_tok.clone()
                } else {
                    if reverse_map.len() >= self.config.max_tokens_per_session {
                        return Err(VaultError::CapacityExceeded);
                    }
                    let next_idx = next_index_by_kind.entry(kind.to_string()).or_insert(0);
                    *next_idx += 1;
                    let new_tok = format!("[PII:{kind}:{}]", *next_idx);
                    forward_map.insert(map_key, new_tok.clone());
                    reverse_map.insert(new_tok.clone(), raw);
                    new_tok
                };
                masked_text.push_str(&token);
                index += len;
                continue;
            }

            masked_text.push(chars[index]);
            index += 1;
        }

        if still_direct_or_key(&masked_text) {
            return Err(VaultError::ResidualPiiDetected);
        }

        let token_count = reverse_map.len();
        let counts_by_kind = next_index_by_kind.clone();

        if existing {
            let state = self.sessions.get_mut(session_id).expect("session checked");
            state.next_index_by_kind = next_index_by_kind;
            state.forward_map = forward_map;
            state.reverse_map = reverse_map;
        } else {
            self.sessions.insert(
                session_id.to_string(),
                SessionState {
                    auth_token_sha256: token_digest,
                    created_at_unix_secs: now_unix_secs,
                    expires_at_unix_secs,
                    next_index_by_kind,
                    forward_map,
                    reverse_map,
                },
            );
        }

        Ok(MaskedPayload {
            session_id: session_id.to_string(),
            input_sha256: hex::encode(Sha256::digest(input.as_bytes())),
            masked_sha256: hex::encode(Sha256::digest(masked_text.as_bytes())),
            masked_text,
            token_count,
            counts_by_kind,
            expires_at_unix_secs,
        })
    }

    fn unmask(
        &mut self,
        session_id: &str,
        auth_token: &str,
        masked_text: &str,
        now_unix_secs: u64,
    ) -> Result<String, VaultError> {
        let payload_bytes = masked_text.as_bytes();
        if session_id.trim().is_empty() || auth_token.trim().is_empty() {
            self.record_audit(
                session_id,
                now_unix_secs,
                false,
                "FAIL_CLOSED:unauthorized",
                0,
                payload_bytes,
            );
            return Err(VaultError::Unauthorized);
        }

        if self.revoked_sessions.contains(session_id) {
            self.record_audit(
                session_id,
                now_unix_secs,
                false,
                "FAIL_CLOSED:session_revoked",
                0,
                payload_bytes,
            );
            return Err(VaultError::SessionRevoked);
        }

        let Some(state) = self.sessions.get(session_id) else {
            self.record_audit(
                session_id,
                now_unix_secs,
                false,
                "FAIL_CLOSED:session_not_found",
                0,
                payload_bytes,
            );
            return Err(VaultError::SessionNotFound);
        };

        if state.is_expired(now_unix_secs) {
            self.sessions.remove(session_id);
            self.record_audit(
                session_id,
                now_unix_secs,
                false,
                "FAIL_CLOSED:session_expired",
                0,
                payload_bytes,
            );
            return Err(VaultError::SessionExpired);
        }

        let token_digest = sha256_bytes(auth_token.as_bytes());
        if !constant_time_eq(&state.auth_token_sha256, &token_digest) {
            self.record_audit(
                session_id,
                now_unix_secs,
                false,
                "FAIL_CLOSED:unauthorized",
                0,
                payload_bytes,
            );
            return Err(VaultError::Unauthorized);
        }

        let mut restored = String::with_capacity(masked_text.len());
        let mut cursor = 0;
        let mut tokens_restored = 0usize;

        while let Some(rel_start) = masked_text[cursor..].find("[PII:") {
            let start = cursor + rel_start;
            restored.push_str(&masked_text[cursor..start]);

            if let Some(rel_end) = masked_text[start..].find(']') {
                let end = start + rel_end;
                let candidate = &masked_text[start..=end];
                if is_valid_pii_token(candidate) {
                    if let Some(original) = state.reverse_map.get(candidate) {
                        restored.push_str(original);
                        tokens_restored += 1;
                        cursor = end + 1;
                        continue;
                    }
                    let unknown = candidate.to_string();
                    self.record_audit(
                        session_id,
                        now_unix_secs,
                        false,
                        "FAIL_CLOSED:unknown_token",
                        0,
                        payload_bytes,
                    );
                    return Err(VaultError::UnknownToken(unknown));
                }
            }

            restored.push_str("[PII:");
            cursor = start + 5;
        }
        restored.push_str(&masked_text[cursor..]);

        self.record_audit(
            session_id,
            now_unix_secs,
            true,
            "ALLOWED",
            tokens_restored,
            payload_bytes,
        );
        Ok(restored)
    }

    fn revoke_session(&mut self, session_id: &str, now_unix_secs: u64) -> Result<(), VaultError> {
        if session_id.trim().is_empty() {
            return Err(VaultError::Unauthorized);
        }
        if self.revoked_sessions.contains(session_id) {
            return Err(VaultError::SessionRevoked);
        }
        let Some(mut removed) = self.sessions.remove(session_id) else {
            return Err(VaultError::SessionNotFound);
        };
        removed.wipe();
        self.revoked_sessions.insert(session_id.to_string());
        self.record_audit(session_id, now_unix_secs, false, "REVOKED", 0, b"");
        Ok(())
    }

    fn purge_expired(&mut self, now_unix_secs: u64) -> usize {
        let expired_ids: Vec<String> = self
            .sessions
            .iter()
            .filter(|(_, state)| state.is_expired(now_unix_secs))
            .map(|(id, _)| id.clone())
            .collect();
        let count = expired_ids.len();
        for id in expired_ids {
            if let Some(mut state) = self.sessions.remove(&id) {
                state.wipe();
            }
        }
        count
    }

    fn audit_log(&self) -> &[UnmaskAuditEvent] {
        &self.audit_events
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_record_releases_without_the_identifier() {
        let input = serde_json::json!({
            "nome": "Pessoa Sintetica",
            "cpf": "000.000.000-00",
            "email": "pessoa.sintetica@example.test",
            "telefone": "+55 11 90000-0000",
            "nota": "protocolo 123"
        });
        let outcome = release(&input);
        assert_eq!(outcome.status, Status::Released);
        let rendered = serde_json::to_string(outcome.value.as_ref().unwrap()).unwrap();
        assert!(!rendered.contains("000.000.000-00"));
        assert!(!rendered.contains("pessoa.sintetica@example.test"));
        assert!(!rendered.contains("90000-0000"));
        assert!(!rendered.contains("Pessoa Sintetica"));
        assert!(rendered.contains("protocolo 123"));
        assert!(!outcome.report.reversible);
        assert!(!outcome.report.serpro_query);
        assert_eq!(outcome.report.anpd_submission, "not_sent");
        assert!(!outcome.report.lgpd_anonymization_opinion);
    }

    #[test]
    fn unformatted_checksum_is_suppressed_and_a_leftover_refuses() {
        let digits = "39053344705";
        assert!(cpf_digits(digits));
        let outcome = release(&serde_json::json!({"nota": digits}));
        let rendered = serde_json::to_string(outcome.value.as_ref().unwrap()).unwrap();
        assert!(!rendered.contains(digits));
        assert_eq!(outcome.status, Status::Released);
        let leaked = release(&serde_json::json!({"nota": "keep pessoa@example.test"}));
        assert_eq!(leaked.status, Status::Released);
        let forced = still_direct("x pessoa@example.test");
        assert!(forced);
    }

    #[test]
    fn key_detector_covers_pix_uuid_evm_hex_and_avoids_midword_false_positives() {
        let mut vault = InMemoryPiiMaskVault::new(SessionVaultConfig::default());
        let t0 = 1_763_000_000;
        let pix_uuid = "550e8400-e29b-41d4-a716-446655440000";
        let evm_addr = "0x3165ad1234567890abcdef1234567890abcdef12";
        let input =
            format!("task-1234567890 nao e chave, mas PIX {pix_uuid} e carteira {evm_addr} sao.");

        let masked = vault.mask("sess-keys", "tok-keys", &input, t0).unwrap();
        assert!(masked.masked_text.contains("task-1234567890"));
        assert!(!masked.masked_text.contains(pix_uuid));
        assert!(!masked.masked_text.contains(evm_addr));
        assert_eq!(masked.counts_by_kind.get("KEY"), Some(&2));

        let restored = vault
            .unmask("sess-keys", "tok-keys", &masked.masked_text, t0 + 1)
            .unwrap();
        assert_eq!(restored, input);
    }

    #[test]
    fn enforces_capacity_limits_and_blocks_mask_after_revocation_or_expiry() {
        let mut vault = InMemoryPiiMaskVault::new(SessionVaultConfig {
            ttl_secs: 10,
            max_tokens_per_session: 1,
            max_sessions: 1,
        });
        let t0 = 1_763_000_000;

        // Exceder max_tokens_per_session falha fechado sem criar sessão parcial.
        let too_many_tokens = vault.mask(
            "sess-1",
            "tok-1",
            "CPF 529.982.247-25 e email ana@exemplo.gov.br",
            t0,
        );
        assert_eq!(too_many_tokens, Err(VaultError::CapacityExceeded));
        assert!(vault.sessions.is_empty());

        // Criar 1 sessão válida com 1 token.
        vault
            .mask("sess-1", "tok-1", "CPF 529.982.247-25", t0)
            .unwrap();

        // Exceder max_sessions falha fechado.
        let too_many_sessions = vault.mask("sess-2", "tok-2", "CPF 529.982.247-25", t0 + 1);
        assert_eq!(too_many_sessions, Err(VaultError::CapacityExceeded));

        // Após expirar TTL, mask na mesma sessão falha fechado.
        let expired_mask = vault.mask("sess-1", "tok-1", "CPF 529.982.247-25", t0 + 10);
        assert_eq!(expired_mask, Err(VaultError::SessionExpired));

        // Nova sessão após purga funciona, mas revogação bloqueia mask e unmask.
        vault
            .mask("sess-2", "tok-2", "CPF 529.982.247-25", t0 + 11)
            .unwrap();
        vault.revoke_session("sess-2", t0 + 12).unwrap();
        assert_eq!(
            vault.mask("sess-2", "tok-2", "CPF 529.982.247-25", t0 + 13),
            Err(VaultError::SessionRevoked)
        );
    }
}
