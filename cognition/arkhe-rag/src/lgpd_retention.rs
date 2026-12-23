//! Contratos explícitos e implementação determinística de governança LGPD para retenção de
//! chunks, eliminação lógica (tombstones conforme LGPD art. 18, VI) e redação de PII brasileira.

use std::collections::BTreeSet;

/// Marcador determinístico substituto para CPF redigido.
pub const REDACTED_CPF_PLACEHOLDER: &str = "[REDACTED_CPF]";
/// Marcador determinístico substituto para CNPJ redigido.
pub const REDACTED_CNPJ_PLACEHOLDER: &str = "[REDACTED_CNPJ]";
/// Marcador determinístico substituto para e-mail redigido.
pub const REDACTED_EMAIL_PLACEHOLDER: &str = "[REDACTED_EMAIL]";
/// Marcador determinístico substituto para telefone brasileiro redigido.
pub const REDACTED_PHONE_PLACEHOLDER: &str = "[REDACTED_PHONE]";

/// Metadados explícitos de ciclo de vida e base legal LGPD associados a um chunk/documento RAG.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ChunkRetentionMetadata {
    /// Instante limite de retenção em milissegundos desde a época Unix.
    /// Quando `Some(ts)`, o chunk é excluído em modo fail-closed para qualquer `now_ms >= ts`.
    pub expires_at_ms: Option<u64>,
    /// Base legal LGPD que autoriza o tratamento do chunk (ex.: `"consentimento"`, `"execucao_contrato"`).
    pub legal_basis: Option<String>,
    /// Identificador lógico do titular dos dados pessoais para eliminação imediata (LGPD art. 18, VI).
    pub subject_id: Option<String>,
}

impl ChunkRetentionMetadata {
    /// Constrói metadados explícitos de retenção e base legal LGPD.
    pub fn new(
        expires_at_ms: Option<u64>,
        legal_basis: Option<String>,
        subject_id: Option<String>,
    ) -> Self {
        Self {
            expires_at_ms,
            legal_basis,
            subject_id,
        }
    }

    /// Define o timestamp limite de retenção (`expires_at_ms`).
    pub fn with_expires_at_ms(mut self, expires_at_ms: u64) -> Self {
        self.expires_at_ms = Some(expires_at_ms);
        self
    }

    /// Define a base legal LGPD do chunk.
    pub fn with_legal_basis(mut self, legal_basis: impl Into<String>) -> Self {
        self.legal_basis = Some(legal_basis.into());
        self
    }

    /// Define o identificador do titular dos dados pessoais (`subject_id`).
    pub fn with_subject_id(mut self, subject_id: impl Into<String>) -> Self {
        self.subject_id = Some(subject_id.into());
        self
    }

    /// Retorna `true` em modo fail-closed quando o chunk atingiu ou ultrapassou `expires_at_ms`.
    pub fn is_expired_at(&self, now_ms: u64) -> bool {
        self.expires_at_ms.is_some_and(|exp| now_ms >= exp)
    }
}

/// Contrato de armazenamento de tombstones para eliminação lógica imediata por documento ou titular
/// (LGPD art. 18, VI).
pub trait LgpdTombstoneStore: Send + Sync {
    /// Marca um documento específico (`doc_id`) para eliminação lógica imediata.
    fn tombstone_document(&mut self, doc_id: &str);

    /// Marca todos os documentos vinculados a um titular (`subject_id`) para eliminação lógica imediata.
    fn tombstone_subject(&mut self, subject_id: &str);

    /// Indica se `doc_id` foi marcado com tombstone.
    fn is_document_tombstoned(&self, doc_id: &str) -> bool;

    /// Indica se `subject_id` foi marcado com tombstone.
    fn is_subject_tombstoned(&self, subject_id: &str) -> bool;

    /// Verifica em modo fail-closed se o documento ou seu titular possui tombstone ativo.
    fn is_tombstoned(&self, doc_id: &str, subject_id: Option<&str>) -> bool;
}

/// Armazenamento determinístico em memória de tombstones LGPD por `doc_id` e `subject_id`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InMemoryTombstoneStore {
    documents: BTreeSet<String>,
    subjects: BTreeSet<String>,
}

/// Alias canônico de registro de tombstones LGPD (art. 18, VI).
pub type TombstoneRegistry = InMemoryTombstoneStore;

impl InMemoryTombstoneStore {
    /// Cria um registro vazio de tombstones LGPD.
    pub fn new() -> Self {
        Self::default()
    }

    /// Retorna a quantidade de documentos marcados com tombstone.
    pub fn document_count(&self) -> usize {
        self.documents.len()
    }

    /// Retorna a quantidade de titulares marcados com tombstone.
    pub fn subject_count(&self) -> usize {
        self.subjects.len()
    }
}

impl LgpdTombstoneStore for InMemoryTombstoneStore {
    fn tombstone_document(&mut self, doc_id: &str) {
        let trimmed = doc_id.trim();
        if !trimmed.is_empty() {
            self.documents.insert(trimmed.to_string());
        }
    }

    fn tombstone_subject(&mut self, subject_id: &str) {
        let trimmed = subject_id.trim();
        if !trimmed.is_empty() {
            self.subjects.insert(trimmed.to_string());
        }
    }

    fn is_document_tombstoned(&self, doc_id: &str) -> bool {
        let trimmed = doc_id.trim();
        !trimmed.is_empty() && self.documents.contains(trimmed)
    }

    fn is_subject_tombstoned(&self, subject_id: &str) -> bool {
        let trimmed = subject_id.trim();
        !trimmed.is_empty() && self.subjects.contains(trimmed)
    }

    fn is_tombstoned(&self, doc_id: &str, subject_id: Option<&str>) -> bool {
        self.is_document_tombstoned(doc_id)
            || subject_id.is_some_and(|sid| self.is_subject_tombstoned(sid))
    }
}

/// Política determinística de redação de PII brasileira aplicada na admissão de documentos RAG.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PiiRedactionPolicy {
    /// Redige CPFs brasileiros (`NNN.NNN.NNN-NN` e sequências válidas de 11 dígitos).
    pub redact_cpf: bool,
    /// Redige CNPJs brasileiros (`NN.NNN.NNN/NNNN-NN`).
    pub redact_cnpj: bool,
    /// Redige endereços de e-mail.
    pub redact_email: bool,
    /// Redige números de telefone brasileiros (com DDD / `+55`).
    pub redact_phone: bool,
}

impl Default for PiiRedactionPolicy {
    fn default() -> Self {
        Self {
            redact_cpf: true,
            redact_cnpj: true,
            redact_email: true,
            redact_phone: true,
        }
    }
}

/// Recibo determinístico com as contagens de ocorrências de PII redigidas na admissão.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PiiRedactionReceipt {
    pub cpf_redacted: usize,
    pub cnpj_redacted: usize,
    pub email_redacted: usize,
    pub phone_redacted: usize,
}

impl PiiRedactionReceipt {
    /// Retorna o total acumulado de ocorrências de PII redigidas.
    pub fn total_redacted(&self) -> usize {
        self.cpf_redacted + self.cnpj_redacted + self.email_redacted + self.phone_redacted
    }

    /// Acumula as contagens de outro recibo neste recibo.
    pub fn merge(&mut self, other: &Self) {
        self.cpf_redacted += other.cpf_redacted;
        self.cnpj_redacted += other.cnpj_redacted;
        self.email_redacted += other.email_redacted;
        self.phone_redacted += other.phone_redacted;
    }
}

/// Contrato de sanitização determinística de PII brasileira em texto de documento RAG.
///
/// # Contrato de invariante Unicode/confusables
/// Implementações devem aplicar normalização Unicode canônica (`NFKC` + remoção de caracteres
/// invisíveis/fillers como `U+200B`, `U+2800`, `U+3164` + folding determinístico UTS #39 de
/// homóglifos cirílicos/gregos) com mapeamento fiel aos offsets de bytes originais antes de
/// detectar e redigir CPF, CNPJ, e-mail e telefone, preservando verbatim o texto não-PII.
pub trait PiiSanitizer: Send + Sync {
    /// Sanitiza `input` substituindo PII conforme a política ativa e retorna o texto redigido
    /// acompanhado do recibo estruturado [`PiiRedactionReceipt`].
    fn redact_text(&self, input: &str) -> (String, PiiRedactionReceipt);
}

impl PiiSanitizer for PiiRedactionPolicy {
    fn redact_text(&self, input: &str) -> (String, PiiRedactionReceipt) {
        let (normalized, orig_ranges) = crate::normalize_for_dlp_scan_with_offsets(input);
        let bytes = normalized.as_bytes();
        let mut out = String::with_capacity(input.len());
        let mut receipt = PiiRedactionReceipt::default();
        let mut orig_cursor = 0;
        let mut i = 0;

        while i < bytes.len() {
            if bytes[i].is_ascii() {
                let matched = if self.redact_cnpj {
                    match_formatted_cnpj(bytes, i).map(|len| {
                        receipt.cnpj_redacted += 1;
                        (len, REDACTED_CNPJ_PLACEHOLDER)
                    })
                } else {
                    None
                }
                .or_else(|| {
                    if self.redact_cpf {
                        match_cpf(bytes, i).map(|len| {
                            receipt.cpf_redacted += 1;
                            (len, REDACTED_CPF_PLACEHOLDER)
                        })
                    } else {
                        None
                    }
                })
                .or_else(|| {
                    if self.redact_email {
                        match_email(bytes, i).map(|len| {
                            receipt.email_redacted += 1;
                            (len, REDACTED_EMAIL_PLACEHOLDER)
                        })
                    } else {
                        None
                    }
                })
                .or_else(|| {
                    if self.redact_phone {
                        match_brazilian_phone(bytes, i).map(|len| {
                            receipt.phone_redacted += 1;
                            (len, REDACTED_PHONE_PLACEHOLDER)
                        })
                    } else {
                        None
                    }
                });

                if let Some((len, placeholder)) = matched {
                    let norm_end = i + len;
                    let orig_start = orig_ranges[i].0.max(orig_cursor);
                    let orig_end = orig_ranges[norm_end - 1].1;
                    if orig_end >= orig_start {
                        out.push_str(&input[orig_cursor..orig_start]);
                        out.push_str(placeholder);
                        orig_cursor = orig_end;
                    }
                    i = norm_end;
                    continue;
                }
            }

            if let Some(ch) = normalized[i..].chars().next() {
                i += ch.len_utf8();
            } else {
                break;
            }
        }

        out.push_str(&input[orig_cursor..]);
        (out, receipt)
    }
}

fn is_left_alnum_boundary(bytes: &[u8], start: usize) -> bool {
    start == 0 || !bytes[start - 1].is_ascii_alphanumeric()
}

fn is_right_alnum_boundary(bytes: &[u8], end: usize) -> bool {
    end >= bytes.len() || !bytes[end].is_ascii_alphanumeric()
}

fn is_digits(bytes: &[u8], start: usize, count: usize) -> bool {
    start + count <= bytes.len() && bytes[start..start + count].iter().all(u8::is_ascii_digit)
}

/// Casa CNPJ formatado `NN.NNN.NNN/NNNN-NN` (18 bytes ASCII).
fn match_formatted_cnpj(bytes: &[u8], start: usize) -> Option<usize> {
    const LEN: usize = 18;
    if start + LEN > bytes.len()
        || !is_left_alnum_boundary(bytes, start)
        || !is_right_alnum_boundary(bytes, start + LEN)
    {
        return None;
    }
    if is_digits(bytes, start, 2)
        && bytes[start + 2] == b'.'
        && is_digits(bytes, start + 3, 3)
        && bytes[start + 6] == b'.'
        && is_digits(bytes, start + 7, 3)
        && bytes[start + 10] == b'/'
        && is_digits(bytes, start + 11, 4)
        && bytes[start + 15] == b'-'
        && is_digits(bytes, start + 16, 2)
    {
        Some(LEN)
    } else {
        None
    }
}

/// Casa CPF formatado `NNN.NNN.NNN-NN` (14 bytes) ou sequência não formatada de 11 dígitos com
/// dígitos verificadores válidos pela regra oficial do CPF.
fn match_cpf(bytes: &[u8], start: usize) -> Option<usize> {
    if !is_left_alnum_boundary(bytes, start) {
        return None;
    }
    // 1. Formato canônico NNN.NNN.NNN-NN (inclui CPFs sintéticos de teste).
    const FORMATTED_LEN: usize = 14;
    if start + FORMATTED_LEN <= bytes.len()
        && is_right_alnum_boundary(bytes, start + FORMATTED_LEN)
        && is_digits(bytes, start, 3)
        && bytes[start + 3] == b'.'
        && is_digits(bytes, start + 4, 3)
        && bytes[start + 7] == b'.'
        && is_digits(bytes, start + 8, 3)
        && bytes[start + 11] == b'-'
        && is_digits(bytes, start + 12, 2)
    {
        return Some(FORMATTED_LEN);
    }

    // 2. Sequência de 11 dígitos sem pontuação, exigindo dígitos verificadores válidos.
    const RAW_LEN: usize = 11;
    if start + RAW_LEN <= bytes.len()
        && is_right_alnum_boundary(bytes, start + RAW_LEN)
        && (start == 0 || !matches!(bytes[start - 1], b'+' | b'('))
        && is_digits(bytes, start, RAW_LEN)
        && has_valid_cpf_check_digits(&bytes[start..start + RAW_LEN])
    {
        return Some(RAW_LEN);
    }

    None
}

fn has_valid_cpf_check_digits(digits: &[u8]) -> bool {
    if digits.len() != 11 {
        return false;
    }
    if digits.iter().all(|&d| d == digits[0]) {
        return false;
    }
    let nums: Vec<u32> = digits.iter().map(|&b| u32::from(b - b'0')).collect();
    let sum1: u32 = (0..9).map(|idx| nums[idx] * (10 - idx as u32)).sum();
    let d1 = match (sum1 * 10) % 11 {
        10 => 0,
        v => v,
    };
    if d1 != nums[9] {
        return false;
    }
    let sum2: u32 = (0..10).map(|idx| nums[idx] * (11 - idx as u32)).sum();
    let d2 = match (sum2 * 10) % 11 {
        10 => 0,
        v => v,
    };
    d2 == nums[10]
}

fn is_email_local_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn is_email_domain_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
}

/// Casa endereço de e-mail ASCII (`local@dominio.tld`).
fn match_email(bytes: &[u8], start: usize) -> Option<usize> {
    if !bytes[start].is_ascii_alphanumeric() {
        return None;
    }
    if start > 0 && is_email_local_char(bytes[start - 1]) {
        return None;
    }
    let mut pos = start;
    while pos < bytes.len() && is_email_local_char(bytes[pos]) {
        pos += 1;
    }
    let local_len = pos - start;
    if local_len == 0 || local_len > 64 || !bytes[pos - 1].is_ascii_alphanumeric() {
        return None;
    }
    if pos >= bytes.len() || bytes[pos] != b'@' {
        return None;
    }
    pos += 1;
    let domain_start = pos;
    while pos < bytes.len() && is_email_domain_char(bytes[pos]) {
        pos += 1;
    }
    // Remove pontuação final que não faz parte do domínio (ex.: ponto final de frase).
    while pos > domain_start && !bytes[pos - 1].is_ascii_alphanumeric() {
        pos -= 1;
    }
    let domain_bytes = &bytes[domain_start..pos];
    if domain_bytes.is_empty() || domain_bytes.len() > 253 {
        return None;
    }
    let domain = std::str::from_utf8(domain_bytes).ok()?;
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || !label.as_bytes()[0].is_ascii_alphanumeric()
            || !label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
        {
            return None;
        }
    }
    let tld = *labels.last()?;
    if tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    if !is_right_alnum_boundary(bytes, pos) {
        return None;
    }
    Some(pos - start)
}

/// Casa telefones brasileiros com DDD/DDI (ex.: `(11) 98765-4321`, `+55 11 98765-4321`,
/// `+55 (11) 3456-7890`, `11 98765-4321`).
fn match_brazilian_phone(bytes: &[u8], start: usize) -> Option<usize> {
    if !is_left_alnum_boundary(bytes, start) {
        return None;
    }
    let mut pos = start;
    let mut has_country_code = false;
    let mut has_paren_ddd = false;

    // Prefixo opcional +55
    if pos + 3 <= bytes.len() && &bytes[pos..pos + 3] == b"+55" {
        has_country_code = true;
        pos += 3;
        if pos < bytes.len() && matches!(bytes[pos], b' ' | b'-') {
            pos += 1;
        }
    }

    // DDD: (DD) ou DD seguido de espaço/hífen
    if pos + 4 <= bytes.len()
        && bytes[pos] == b'('
        && is_digits(bytes, pos + 1, 2)
        && bytes[pos + 3] == b')'
    {
        has_paren_ddd = true;
        pos += 4;
        if pos < bytes.len() && matches!(bytes[pos], b' ' | b'-') {
            pos += 1;
        }
    } else if is_digits(bytes, pos, 2)
        && pos + 2 < bytes.len()
        && matches!(bytes[pos + 2], b' ' | b'-')
    {
        pos += 3;
    } else {
        return None;
    }

    // Assinante com hífen: 9NNNN-NNNN (celular) ou NNNN-NNNN (fixo)
    if is_digits(bytes, pos, 5)
        && bytes[pos] == b'9'
        && pos + 10 <= bytes.len()
        && bytes[pos + 5] == b'-'
        && is_digits(bytes, pos + 6, 4)
        && is_right_alnum_boundary(bytes, pos + 10)
    {
        return Some((pos + 10) - start);
    }
    if is_digits(bytes, pos, 4)
        && pos + 9 <= bytes.len()
        && bytes[pos + 4] == b'-'
        && is_digits(bytes, pos + 5, 4)
        && is_right_alnum_boundary(bytes, pos + 9)
    {
        return Some((pos + 9) - start);
    }

    // Assinante sem hífen apenas quando há +55 ou DDD entre parênteses.
    if has_country_code || has_paren_ddd {
        if is_digits(bytes, pos, 9) && bytes[pos] == b'9' && is_right_alnum_boundary(bytes, pos + 9)
        {
            return Some((pos + 9) - start);
        }
        if is_digits(bytes, pos, 8) && is_right_alnum_boundary(bytes, pos + 8) {
            return Some((pos + 8) - start);
        }
    }

    None
}
