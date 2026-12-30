//! AKG-CITE-0001 / AKG-CITE-0002 — Citation verification with exact entity
//! matching, negation-aware overlap pre-filtering, and digest-pinned local ONNX
//! NLI entailment verification.
//!
//! Three layers, all fail-closed:
//! 1. Entity exactness — every entity in a claim must occur literally in the
//!    cited chunk (case-sensitive, no normalization).
//! 2. Negation-aware keyword overlap (`OverlapVerifier`) — preserves negation
//!    markers (`not`, `no`, `never`, etc.), rejects negation polarity inversions,
//!    and checks Jaccard keyword overlap.
//! 3. Local NLI entailment (`NliEntailmentVerifier`) — verifies the SHA-256
//!    digest of a pinned local ONNX cross-encoder model (zero network calls)
//!    and rejects any claim classified as `contradiction` or `neutral` with
//!    `CitationError::SemanticContradiction`.

use std::collections::HashSet;

#[path = "citation_clauses.rs"]
mod citation_clauses;
#[path = "citation_nli.rs"]
mod citation_nli;

use citation_clauses::{
    build_evidence_cache, has_clause_antonym_or_role_inversion_from_analyzed,
    has_negation_mismatch_from_analyzed, has_scoped_negation_or_role_inversion_from_analyzed,
    AnalyzedText,
};
pub use citation_clauses::{has_negation_mismatch, has_scoped_negation_or_role_inversion};
pub use citation_nli::{build_default_nli_onnx_bytes, sha256_hex, NliEntailmentVerifier};
use citation_nli::{has_antonym_inversion_from_analyzed, has_antonym_inversion_sets};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NliLabel {
    Contradiction,
    Neutral,
    Entailment,
}

impl NliLabel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Contradiction => "contradiction",
            Self::Neutral => "neutral",
            Self::Entailment => "entailment",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct NliScore {
    pub label: NliLabel,
    pub contradiction: f64,
    pub neutral: f64,
    pub entailment: f64,
}

/// Limiar probabilístico validado no intervalo fechado `[0.0, 1.0]`.
///
/// Rejeita `NaN`, `±Inf` e valores fora de `[0.0, 1.0]` na construção,
/// eliminando comparações *fail-open* como `score < f64::NAN`.
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd)]
pub struct UnitThreshold(f64);

impl UnitThreshold {
    /// Constrói um limiar validado garantindo finitude e intervalo `[0.0, 1.0]`.
    pub fn try_new(value: f64) -> Result<Self, CitationError> {
        if !value.is_finite() || !(0.0..=1.0).contains(&value) {
            return Err(CitationError::InvalidThreshold { value });
        }
        Ok(Self(if value == 0.0 { 0.0 } else { value }))
    }

    /// Retorna o valor `f64` garantidamente finito no intervalo `[0.0, 1.0]`.
    pub const fn get(self) -> f64 {
        self.0
    }

    /// Construtor interno `const` para constantes pré-validadas em `[0.0, 1.0]`.
    pub(crate) const fn from_valid_const(value: f64) -> Self {
        Self(value)
    }
}

impl NliScore {
    /// Converte as probabilidades NLI para basis points `(contradiction_bps, neutral_bps, entailment_bps)`
    /// somando `10_000`, rejeitando `NaN`, `±Inf` ou valores fora de `[0.0, 1.0]`.
    pub fn try_to_bps(&self) -> Result<(u32, u32, u32), CitationError> {
        let valid = |v: f64| v.is_finite() && (0.0..=1.0).contains(&v);
        if !valid(self.contradiction) || !valid(self.neutral) || !valid(self.entailment) {
            return Err(CitationError::InvalidNliScore {
                contradiction: self.contradiction,
                neutral: self.neutral,
                entailment: self.entailment,
            });
        }
        let c_min = ((self.contradiction * 10_000.0).round() as u32).min(10_000);
        let n = ((self.neutral * 10_000.0).round() as u32).min(10_000 - c_min);
        let e = ((self.entailment * 10_000.0).round() as u32).min(10_000 - c_min - n);
        let c = 10_000 - n - e;
        Ok((c, n, e))
    }

    /// Basis-point integer encoding `(contradiction_bps, neutral_bps, entailment_bps)`
    /// summing to 10_000 for deterministic integer-only JSON/CBOR reports.
    ///
    /// Em modo *fail-closed*, retorna `(10_000, 0, 0)` (100% contradição) caso qualquer
    /// componente seja `NaN`, `±Inf` ou esteja fora de `[0.0, 1.0]`.
    pub fn to_bps(&self) -> (u32, u32, u32) {
        self.try_to_bps().unwrap_or((10_000, 0, 0))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NliModelError {
    Io(String),
    InvalidDigestFormat(String),
    DigestMismatch { expected: String, actual: String },
    InvalidOnnxFormat(String),
}

impl std::fmt::Display for NliModelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "failed to read local ONNX NLI model: {msg}"),
            Self::InvalidDigestFormat(d) => write!(f, "invalid pinned SHA-256 digest: {d}"),
            Self::DigestMismatch { expected, actual } => {
                write!(
                    f,
                    "ONNX model SHA-256 mismatch: expected {expected}, got {actual}"
                )
            }
            Self::InvalidOnnxFormat(msg) => write!(f, "invalid ONNX cross-encoder model: {msg}"),
        }
    }
}

impl std::error::Error for NliModelError {}

#[derive(Debug, Clone, PartialEq)]
pub enum CitationError {
    UnknownEvidence(String),
    EntityNotInEvidence {
        entity: String,
        chunk: String,
    },
    InsufficientSupport {
        claim: String,
        score: f64,
    },
    SemanticContradiction {
        claim: String,
        chunk: String,
        verdict: NliLabel,
        entailment_score: f64,
        contradiction_score: f64,
    },
    /// Claim ou evidência rejeitada em modo fail-closed por conter caractere
    /// invisível de controle (`Cf`, bidi overrides, Unicode Tags) ou mistura
    /// intra-token de scripts confusáveis (ex.: Latim + Cirílico/Grego).
    SuspiciousUnicodeObfuscation {
        codepoint: u32,
    },
    /// Limiar probabilístico inválido (`NaN`, `±Inf` ou fora de `[0.0, 1.0]`).
    InvalidThreshold {
        value: f64,
    },
    /// Pontuação NLI inválida (`NaN`, `±Inf` ou componente fora de `[0.0, 1.0]`).
    InvalidNliScore {
        contradiction: f64,
        neutral: f64,
        entailment: f64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntityKind {
    ProperNoun,
    Acronym,
    Numeral,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entity {
    pub kind: EntityKind,
    pub text: String,
}

/// A view over a retrieval chunk. Decoupled from `RetrievalChunk` so the
/// verifier can be tested without the full `arkhe-rag` types.
#[derive(Debug, Clone, Copy)]
pub struct Evidence<'a> {
    pub id: &'a str,
    pub text: &'a str,
}

/// A claim extracted from a `RagResponse`. Borrows from the response.
#[derive(Debug, Clone, Copy)]
pub struct Claim<'a> {
    pub text: &'a str,
    pub evidence_id: &'a str,
}

pub trait CitationVerifier: Send + Sync {
    fn verify(&self, claims: &[Claim<'_>], evidence: &[Evidence<'_>]) -> Result<(), CitationError>;
}

#[derive(Debug, Clone)]
pub struct OverlapVerifier {
    min_keyword_overlap: UnitThreshold,
}

impl Default for OverlapVerifier {
    fn default() -> Self {
        Self {
            min_keyword_overlap: UnitThreshold::from_valid_const(0.5),
        }
    }
}

impl OverlapVerifier {
    /// Constrói um `OverlapVerifier` com limiar mínimo validado em `[0.0, 1.0]`.
    pub fn with_min_overlap(min_keyword_overlap: f64) -> Result<Self, CitationError> {
        Ok(Self {
            min_keyword_overlap: UnitThreshold::try_new(min_keyword_overlap)?,
        })
    }

    /// Retorna o limiar mínimo de sobreposição de palavras-chave validado.
    pub const fn min_keyword_overlap(&self) -> UnitThreshold {
        self.min_keyword_overlap
    }
}

// ---- Unicode obfuscation guard (O(N) tempo, O(1) espaço auxiliar por token) ----

const SCRIPT_LATIN: u8 = 1 << 0;
const SCRIPT_CYRILLIC: u8 = 1 << 1;
const SCRIPT_GREEK: u8 = 1 << 2;

/// Detecta caracteres invisíveis de controle (`Cf`), overrides/isolates bidi,
/// Unicode Tags (`U+E0000..=U+E007F`), fillers e controles não-whitespace.
fn is_suspicious_unicode_control(ch: char) -> bool {
    crate::is_invisible_or_filler(ch)
        || matches!(
            ch,
            '\u{0080}'..='\u{009F}'
                | '\u{0600}'..='\u{0605}'
                | '\u{06DD}'
                | '\u{070F}'
                | '\u{0890}'..='\u{0891}'
                | '\u{08E2}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D173}'..='\u{1D17A}'
        )
}

/// Mapeia um caractere alfabético para sua máscara de script confusável
/// (`LATIN = 1<<0`, `CYRILLIC = 1<<1`, `GREEK = 1<<2`), ou `0` para outros scripts/dígitos.
fn confusable_script_bit(ch: char) -> u8 {
    match ch {
        'A'..='Z'
        | 'a'..='z'
        | '\u{00C0}'..='\u{00D6}'
        | '\u{00D8}'..='\u{00F6}'
        | '\u{00F8}'..='\u{024F}'
        | '\u{1E00}'..='\u{1EFF}'
        | '\u{2C60}'..='\u{2C7F}'
        | '\u{A720}'..='\u{A7FF}'
        | '\u{AB30}'..='\u{AB6F}'
        | '\u{FB00}'..='\u{FB06}'
        | '\u{FF21}'..='\u{FF3A}'
        | '\u{FF41}'..='\u{FF5A}' => SCRIPT_LATIN,
        '\u{0400}'..='\u{04FF}'
        | '\u{0500}'..='\u{052F}'
        | '\u{1C80}'..='\u{1C8F}'
        | '\u{2DE0}'..='\u{2DFF}'
        | '\u{A640}'..='\u{A69F}' => SCRIPT_CYRILLIC,
        '\u{0370}'..='\u{03FF}' | '\u{1F00}'..='\u{1FFF}' => SCRIPT_GREEK,
        _ => 0,
    }
}

/// Rejeita em modo fail-closed (tempo O(N), espaço auxiliar O(1) por token)
/// qualquer texto contendo caracteres invisíveis/controle (`Cf`, bidi overrides,
/// Unicode Tags) ou mistura intra-token de scripts confusáveis (Latim, Cirílico, Grego).
pub fn reject_suspicious_unicode(text: &str) -> Result<(), CitationError> {
    let mut token_scripts: u8 = 0;
    for ch in text.chars() {
        if is_suspicious_unicode_control(ch) {
            return Err(CitationError::SuspiciousUnicodeObfuscation {
                codepoint: ch as u32,
            });
        }
        if crate::is_combining_mark(ch) {
            // Marcas combinantes pertencem ao mesmo token e não reiniciam a máscara.
            continue;
        }
        if ch.is_alphanumeric() || ch == '_' {
            token_scripts |= confusable_script_bit(ch);
            if token_scripts.count_ones() > 1 {
                return Err(CitationError::SuspiciousUnicodeObfuscation {
                    codepoint: ch as u32,
                });
            }
        } else {
            token_scripts = 0;
        }
    }
    Ok(())
}

pub(super) fn validate_unicode_inputs(
    claims: &[Claim<'_>],
    evidence: &[Evidence<'_>],
) -> Result<(), CitationError> {
    for chunk in evidence {
        reject_suspicious_unicode(chunk.text)?;
    }
    for claim in claims {
        reject_suspicious_unicode(claim.text)?;
    }
    Ok(())
}

// ---- Tokenizer (hand-rolled) ----

/// Identifica caracteres invisíveis, zero-width, controles bidirecionais, fillers,
/// Unicode Tags e seletores de variação que devem ser removidos antes da tokenização.
#[inline]
fn is_invisible_citation_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

/// Dobra formas ASCII de largura completa (`U+FF01..=U+FF5E` -> `0x21..=0x7E`),
/// espaço ideográfico (`U+3000` -> `' '`) e homóglifos confusáveis cirílicos/gregos
/// (subconjunto UTS #39) via tabela estática `match` em O(1), preservando caixa e
/// diacríticos latinos.
#[inline]
fn fold_citation_char(ch: char) -> char {
    match ch {
        '\u{FF01}'..='\u{FF5E}' => char::from_u32(ch as u32 - 0xFEE0).unwrap_or(ch),
        '\u{3000}' => ' ',
        // Cirílico maiúsculo -> Latino ASCII maiúsculo
        '\u{0410}' => 'A',              // А
        '\u{0412}' => 'B',              // В
        '\u{0421}' => 'C',              // С
        '\u{0415}' => 'E',              // Е
        '\u{041D}' => 'H',              // Н
        '\u{0406}' | '\u{04C0}' => 'I', // І, Ӏ
        '\u{0408}' => 'J',              // Ј
        '\u{041A}' => 'K',              // К
        '\u{041C}' => 'M',              // М
        '\u{041E}' => 'O',              // О
        '\u{0420}' => 'P',              // Р
        '\u{051A}' => 'Q',              // Ԛ
        '\u{0405}' => 'S',              // Ѕ
        '\u{0422}' => 'T',              // Т
        '\u{051C}' => 'W',              // Ԝ
        '\u{0425}' => 'X',              // Х
        '\u{04AE}' => 'Y',              // Ү
        // Cirílico minúsculo -> Latino ASCII minúsculo
        '\u{0430}' => 'a', // а
        '\u{0441}' => 'c', // с
        '\u{0501}' => 'd', // ԁ
        '\u{0435}' => 'e', // е
        '\u{04BB}' => 'h', // һ
        '\u{0456}' => 'i', // і
        '\u{0458}' => 'j', // ј
        '\u{043A}' => 'k', // к
        '\u{04CF}' => 'l', // ӏ
        '\u{043E}' => 'o', // о
        '\u{0440}' => 'p', // р
        '\u{051B}' => 'q', // ԛ
        '\u{0455}' => 's', // ѕ
        '\u{0475}' => 'v', // ѵ
        '\u{051D}' => 'w', // ԝ
        '\u{0445}' => 'x', // х
        '\u{0443}' => 'y', // у
        // Grego maiúsculo -> Latino ASCII maiúsculo
        '\u{0391}' => 'A', // Α
        '\u{0392}' => 'B', // Β
        '\u{03F9}' => 'C', // Ϲ
        '\u{0395}' => 'E', // Ε
        '\u{0397}' => 'H', // Η
        '\u{0399}' => 'I', // Ι
        '\u{039A}' => 'K', // Κ
        '\u{039C}' => 'M', // Μ
        '\u{039D}' => 'N', // Ν
        '\u{039F}' => 'O', // Ο
        '\u{03A1}' => 'P', // Ρ
        '\u{03A4}' => 'T', // Τ
        '\u{03A5}' => 'Y', // Υ
        '\u{03A7}' => 'X', // Χ
        '\u{0396}' => 'Z', // Ζ
        // Grego minúsculo -> Latino ASCII minúsculo
        '\u{03B1}' => 'a', // α
        '\u{03F2}' => 'c', // ϲ
        '\u{03B5}' => 'e', // ε
        '\u{03B9}' => 'i', // ι
        '\u{03BA}' => 'k', // κ
        '\u{03BF}' => 'o', // ο
        '\u{03C1}' => 'p', // ρ
        '\u{03C4}' => 't', // τ
        '\u{03C5}' => 'u', // υ
        '\u{03BD}' => 'v', // ν
        '\u{03C7}' => 'x', // χ
        other => other,
    }
}

/// Normaliza texto de citação em passagem única O(N) antes da tokenização:
/// remove caracteres invisíveis/zero-width/bidi/fillers/tags/seletores de variação
/// e dobra formas ASCII de largura completa (`U+FF01..=U+FF5E`) e homóglifos
/// confusáveis cirílicos/gregos (subconjunto UTS #39), preservando caixa e
/// diacríticos latinos para exatidão literal de entidades.
pub(crate) fn canonicalize_citation_text(input: &str) -> String {
    if input.is_ascii() {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if is_invisible_citation_char(ch) {
            continue;
        }
        out.push(fold_citation_char(ch));
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word(String),
    Numeral(String),
    Punct(char),
}

fn tokenize_canonical(input: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut iter = input.char_indices().peekable();
    while let Some((start, ch)) = iter.next() {
        let is_num_start = ch.is_ascii_digit()
            || (ch == '-' && iter.peek().is_some_and(|&(_, next)| next.is_ascii_digit()));
        if is_num_start {
            let mut end = start + ch.len_utf8();
            while let Some(&(pos, c)) = iter.peek() {
                if c.is_ascii_digit() {
                    iter.next();
                    end = pos + c.len_utf8();
                } else if c == '.' || c == ',' {
                    let mut lookahead = iter.clone();
                    lookahead.next();
                    if let Some((next_pos, next_c)) = lookahead.next() {
                        if next_c.is_ascii_digit() {
                            iter = lookahead;
                            end = next_pos + next_c.len_utf8();
                            continue;
                        }
                    }
                    break;
                } else {
                    break;
                }
            }
            tokens.push(Token::Numeral(input[start..end].to_string()));
        } else if ch.is_alphanumeric() || ch == '_' {
            let mut end = start + ch.len_utf8();
            while let Some(&(pos, c)) = iter.peek() {
                if c.is_alphanumeric() || c == '_' {
                    iter.next();
                    end = pos + c.len_utf8();
                } else {
                    break;
                }
            }
            tokens.push(Token::Word(input[start..end].to_string()));
        } else {
            tokens.push(Token::Punct(ch));
        }
    }
    tokens
}

fn tokenize(input: &str) -> Vec<Token> {
    let canonical = canonicalize_citation_text(input);
    tokenize_canonical(&canonical)
}

// ---- Entity extraction ----

// Negation words ("Not", "No") are intentionally excluded from stopwords so
// polarity reversals are never silently discarded.
const CAPITALIZED_STOPWORDS: &[&str] = &[
    "The",
    "This",
    "That",
    "These",
    "Those",
    "However",
    "Therefore",
    "In",
    "On",
    "At",
    "For",
    "But",
    "And",
    "Or",
    "A",
    "An",
    "It",
    "We",
    "They",
    "He",
    "She",
    "I",
    "You",
    "If",
    "When",
    "While",
    "Although",
    "Because",
    "Since",
    "After",
    "Before",
    "During",
    "As",
    "By",
    "Of",
    "To",
    "With",
    "From",
    "Yes",
];

fn classify_word_entity(w: &str) -> Option<Entity> {
    let first = w.chars().next()?;
    if !first.is_uppercase() || CAPITALIZED_STOPWORDS.contains(&w) {
        return None;
    }
    let mut alpha_count = 0usize;
    let mut all_upper = true;
    for c in w.chars() {
        if c.is_alphabetic() {
            alpha_count += 1;
            if !c.is_uppercase() {
                all_upper = false;
            }
        }
    }
    let is_all_caps = alpha_count >= 2 && all_upper;
    let kind = if is_all_caps && alpha_count <= 6 {
        EntityKind::Acronym
    } else {
        EntityKind::ProperNoun
    };
    Some(Entity {
        kind,
        text: w.to_string(),
    })
}

pub fn extract_entities(claim_text: &str) -> Vec<Entity> {
    let mut entities = Vec::new();
    for tok in tokenize(claim_text) {
        match tok {
            Token::Numeral(n) => entities.push(Entity {
                kind: EntityKind::Numeral,
                text: n,
            }),
            Token::Word(w) => {
                if let Some(entity) = classify_word_entity(&w) {
                    entities.push(entity);
                }
            }
            Token::Punct(_) => {}
        }
    }
    entities
}

// ---- Keyword overlap & negation polarity ----

// Negation markers ("not", "no") are intentionally preserved as meaningful tokens.
const STOPWORDS_LOWER: &[&str] = &[
    "the", "a", "an", "is", "are", "was", "were", "be", "been", "being", "of", "to", "in", "on",
    "at", "for", "with", "by", "from", "as", "and", "or", "but", "if", "then", "than", "that",
    "this", "it", "its", "we", "they", "he", "she", "i", "you", "his", "her", "their", "our",
    "your", "my", "me", "us", "them", "him",
];

const NEGATION_TOKENS: &[&str] = &[
    "not", "no", "never", "none", "neither", "nor", "cannot", "without", "nowhere", "nobody",
    "nothing",
    // Portuguese negation markers (ASCII-folded; kept out of STOPWORDS_LOWER).
    "nao", "nunca", "jamais", "nenhum", "nenhuma", "nenhuns", "nenhumas", "nem", "sem", "ninguem",
    "nada",
];

fn keyword_set(text: &str) -> HashSet<String> {
    tokenize(text)
        .into_iter()
        .filter_map(|t| match t {
            Token::Word(w) => Some(w.to_lowercase()),
            _ => None,
        })
        .filter(|w| !STOPWORDS_LOWER.contains(&w.as_str()))
        .collect()
}

fn keyword_overlap_sets(sa: &HashSet<String>, sb: &HashSet<String>) -> f64 {
    let inter = sa.intersection(sb).count();
    let union = sa.len() + sb.len() - inter;
    if union == 0 {
        return 0.0;
    }
    inter as f64 / union as f64
}

fn keyword_overlap_from_analyzed(a: &AnalyzedText, b: &AnalyzedText) -> f64 {
    keyword_overlap_sets(&a.keywords, &b.keywords)
}

pub fn keyword_overlap(a: &str, b: &str) -> f64 {
    let sa = keyword_set(a);
    let sb = keyword_set(b);
    keyword_overlap_sets(&sa, &sb)
}

// ---- Verifier (fast negation-aware lexical pre-filter) ----

impl OverlapVerifier {
    fn verify_claim_with_cache(
        &self,
        claim: &Claim<'_>,
        claim_analyzed: &AnalyzedText,
        chunk: &Evidence<'_>,
        chunk_cache: &mut Option<AnalyzedText>,
    ) -> Result<(), CitationError> {
        // 2. Entity exactness — case-sensitive, no normalization.
        for entity in &claim_analyzed.entities {
            if !chunk.text.contains(&entity.text) {
                return Err(CitationError::EntityNotInEvidence {
                    entity: entity.text.clone(),
                    chunk: chunk.id.to_string(),
                });
            }
        }

        let chunk_analyzed = chunk_cache.get_or_insert_with(|| AnalyzedText::new(chunk.text));

        // 3. Explicit clause-scoped negation polarity, role inversion, and antonym check.
        if has_scoped_negation_or_role_inversion_from_analyzed(claim_analyzed, chunk_analyzed)
            || has_antonym_inversion_from_analyzed(chunk_analyzed, claim_analyzed)
        {
            return Err(CitationError::SemanticContradiction {
                claim: claim.text.to_string(),
                chunk: chunk.id.to_string(),
                verdict: NliLabel::Contradiction,
                entailment_score: 0.0,
                contradiction_score: 1.0,
            });
        }

        // 4. Keyword overlap for generic claims.
        let score = keyword_overlap_from_analyzed(claim_analyzed, chunk_analyzed);
        if !score.is_finite() || score < self.min_keyword_overlap.get() {
            return Err(CitationError::InsufficientSupport {
                claim: claim.text.to_string(),
                score: if score.is_finite() { score } else { 0.0 },
            });
        }
        Ok(())
    }
}

impl CitationVerifier for OverlapVerifier {
    fn verify(&self, claims: &[Claim<'_>], evidence: &[Evidence<'_>]) -> Result<(), CitationError> {
        if claims.is_empty() {
            return Err(CitationError::InsufficientSupport {
                claim: String::new(),
                score: 0.0,
            });
        }
        validate_unicode_inputs(claims, evidence)?;
        let mut evidence_cache = build_evidence_cache(evidence);
        for claim in claims {
            // 1. Resolve the cited chunk in O(1) via lazy evidence cache.
            let (chunk, cached_analyzed) = evidence_cache
                .get_mut(claim.evidence_id)
                .ok_or_else(|| CitationError::UnknownEvidence(claim.evidence_id.to_string()))?;
            let chunk = *chunk;
            let claim_analyzed = AnalyzedText::new(claim.text);
            self.verify_claim_with_cache(claim, &claim_analyzed, chunk, cached_analyzed)?;
        }
        Ok(())
    }
}

/// Adapter from raw parts, for callers that do not have `Evidence` literals.
pub fn evidence_from_chunk<'a>(id: &'a str, text: &'a str) -> Evidence<'a> {
    Evidence { id, text }
}

#[cfg(test)]
mod tests {
    use super::citation_clauses::{
        canonicalize_lexical_token, extract_clauses, has_clause_antonym_or_role_inversion,
        has_negation_mismatch_clauses,
    };
    use super::*;

    #[test]
    fn test_entity_role_negation_swap_rejected_by_overlap_and_nli() {
        let overlap = OverlapVerifier::default();
        let nli = NliEntailmentVerifier::default_pinned();

        // 1. Scoped negation swap across clauses (identical global negation count = 1).
        let scoped_cases = [
            (
                "Alice is not authorized, while Bob is authorized.",
                "Alice is authorized, while Bob is not authorized.",
            ),
            (
                "Alice não está autorizada, mas Bob está autorizado.",
                "Alice está autorizada, mas Bob não está autorizado.",
            ),
            (
                "Alice is authorized and Bob is not authorized.",
                "Alice is not authorized and Bob is authorized.",
            ),
            (
                "users may read logs not delete logs",
                "users may not read logs delete logs",
            ),
        ];

        for (source, swapped_claim) in scoped_cases {
            assert!(
                has_negation_mismatch(swapped_claim, source),
                "expected clause-scoped negation mismatch for claim={swapped_claim:?}, source={source:?}"
            );
            assert!(has_scoped_negation_or_role_inversion(swapped_claim, source));

            let evidence = [Evidence {
                id: "e1",
                text: source,
            }];
            let claims = [Claim {
                text: swapped_claim,
                evidence_id: "e1",
            }];

            assert!(
                matches!(
                    overlap.verify(&claims, &evidence),
                    Err(CitationError::SemanticContradiction {
                        verdict: NliLabel::Contradiction,
                        ..
                    })
                ),
                "OverlapVerifier must reject scoped negation swap: {swapped_claim:?}"
            );
            assert!(
                matches!(
                    nli.verify(&claims, &evidence),
                    Err(CitationError::SemanticContradiction {
                        verdict: NliLabel::Contradiction,
                        ..
                    })
                ),
                "NliEntailmentVerifier must reject scoped negation swap: {swapped_claim:?}"
            );
            let score = nli
                .score_pair(source, swapped_claim)
                .expect("NLI score for scoped negation swap");
            assert_eq!(score.label, NliLabel::Contradiction);
        }

        // 2. Subject-predicate / entity role order inversion (zero negations, 100% BoW overlap).
        let role_cases = [
            (
                "Alice authorized Bob to access the vault.",
                "Bob authorized Alice to access the vault.",
            ),
            (
                "Alice transferred 500 credits to Bob.",
                "Bob transferred 500 credits to Alice.",
            ),
            (
                "Alice autorizou Bob a transferir recursos.",
                "Bob autorizou Alice a transferir recursos.",
            ),
            (
                "admin approves user requests",
                "user approves admin requests",
            ),
        ];

        for (source, swapped_claim) in role_cases {
            assert!(
                has_scoped_negation_or_role_inversion(swapped_claim, source),
                "expected role inversion for claim={swapped_claim:?}, source={source:?}"
            );

            let evidence = [Evidence {
                id: "e1",
                text: source,
            }];
            let claims = [Claim {
                text: swapped_claim,
                evidence_id: "e1",
            }];

            assert!(
                matches!(
                    overlap.verify(&claims, &evidence),
                    Err(CitationError::SemanticContradiction {
                        verdict: NliLabel::Contradiction,
                        ..
                    })
                ),
                "OverlapVerifier must reject entity role inversion: {swapped_claim:?}"
            );
            assert!(
                matches!(
                    nli.verify(&claims, &evidence),
                    Err(CitationError::SemanticContradiction {
                        verdict: NliLabel::Contradiction,
                        ..
                    })
                ),
                "NliEntailmentVerifier must reject entity role inversion: {swapped_claim:?}"
            );
            let score = nli
                .score_pair(source, swapped_claim)
                .expect("NLI score for entity role inversion");
            assert_eq!(score.label, NliLabel::Contradiction);
        }
    }

    #[test]
    fn test_overlap_verifier_rejects_antonym_and_clause_antonym_swap() {
        let overlap = OverlapVerifier::default();
        let nli = NliEntailmentVerifier::default_pinned();

        let antonym_cases = [
            (
                "transfer is prohibited by policy",
                "transfer is permitted by policy",
            ),
            (
                "transferencia externa e proibida pela politica interna",
                "transferencia externa e permitida pela politica interna",
            ),
            // Both antonyms appear in both texts, but swapped across entities/clauses.
            (
                "Alice is allowed, while Bob is prohibited.",
                "Bob is allowed, while Alice is prohibited.",
            ),
        ];

        for (source, claim_text) in antonym_cases {
            let evidence = [Evidence {
                id: "e1",
                text: source,
            }];
            let claims = [Claim {
                text: claim_text,
                evidence_id: "e1",
            }];
            assert!(
                matches!(
                    overlap.verify(&claims, &evidence),
                    Err(CitationError::SemanticContradiction {
                        verdict: NliLabel::Contradiction,
                        ..
                    })
                ),
                "OverlapVerifier must reject antonym inversion: {claim_text:?}"
            );
            assert!(
                matches!(
                    nli.verify(&claims, &evidence),
                    Err(CitationError::SemanticContradiction {
                        verdict: NliLabel::Contradiction,
                        ..
                    })
                ),
                "NliEntailmentVerifier must reject antonym inversion: {claim_text:?}"
            );
        }
    }

    #[test]
    fn test_benign_clause_reordering_and_faithful_subclaim_pass() {
        let overlap = OverlapVerifier::default();
        let nli = NliEntailmentVerifier::default_pinned();

        let source = "Alice is not authorized, while Bob is authorized.";
        let reordered = "Bob is authorized, while Alice is not authorized.";
        assert!(!has_negation_mismatch(reordered, source));
        assert!(!has_scoped_negation_or_role_inversion(reordered, source));

        let evidence = [Evidence {
            id: "e1",
            text: source,
        }];
        let reordered_claim = [Claim {
            text: reordered,
            evidence_id: "e1",
        }];
        assert!(overlap.verify(&reordered_claim, &evidence).is_ok());
        assert!(nli.verify(&reordered_claim, &evidence).is_ok());

        // Faithful sub-claim preserves local polarity of Bob's clause.
        assert!(!has_negation_mismatch("Bob is authorized.", source));
        assert!(!has_scoped_negation_or_role_inversion(
            "Bob is authorized.",
            source
        ));

        // Contradictory sub-claim flips local polarity of Alice's clause.
        assert!(has_negation_mismatch("Alice is authorized.", source));
        assert!(has_scoped_negation_or_role_inversion(
            "Alice is authorized.",
            source
        ));

        // Symmetric entity coordination without a separating predicate is not a role inversion.
        assert!(!has_scoped_negation_or_role_inversion(
            "Bob and Alice are authorized.",
            "Alice and Bob are authorized.",
        ));
    }

    #[test]
    fn test_analyzed_text_single_pass_parity_with_standalone_helpers() {
        let pairs = [
            (
                "Alice is not authorized, while Bob is authorized.",
                "Alice is authorized, while Bob is not authorized.",
            ),
            (
                "Transfer isn't prohibited by Policy 2026 in São Paulo.",
                "Transfer is permitted by Policy 2026 in São Paulo.",
            ),
            (
                "Alice não está autorizada, mas Bob está autorizado.",
                "Bob está autorizado, mas Alice não está autorizada.",
            ),
            (
                "Alice transferred 500.50 credits to Bob via NASA.",
                "Bob transferred 500.50 credits to Alice via NASA.",
            ),
            ("the a an", "the a an"),
        ];

        for (premise, hypothesis) in pairs {
            let p_analyzed = AnalyzedText::new(premise);
            let h_analyzed = AnalyzedText::new(hypothesis);

            assert_eq!(p_analyzed.entities, extract_entities(premise));
            assert_eq!(h_analyzed.entities, extract_entities(hypothesis));
            assert_eq!(p_analyzed.keywords, keyword_set(premise));
            assert_eq!(h_analyzed.keywords, keyword_set(hypothesis));
            assert_eq!(
                keyword_overlap_from_analyzed(&h_analyzed, &p_analyzed).to_bits(),
                keyword_overlap(hypothesis, premise).to_bits()
            );
            assert_eq!(
                has_negation_mismatch_from_analyzed(&h_analyzed, &p_analyzed),
                has_negation_mismatch(hypothesis, premise)
            );
            assert_eq!(
                has_scoped_negation_or_role_inversion_from_analyzed(&h_analyzed, &p_analyzed),
                has_scoped_negation_or_role_inversion(hypothesis, premise)
            );
            let p_folded: HashSet<String> = tokenize(premise)
                .into_iter()
                .filter_map(|t| match t {
                    Token::Word(w) => Some(canonicalize_lexical_token(&w)),
                    _ => None,
                })
                .filter(|w| !STOPWORDS_LOWER.contains(&w.as_str()))
                .collect();
            let h_folded: HashSet<String> = tokenize(hypothesis)
                .into_iter()
                .filter_map(|t| match t {
                    Token::Word(w) => Some(canonicalize_lexical_token(&w)),
                    _ => None,
                })
                .filter(|w| !STOPWORDS_LOWER.contains(&w.as_str()))
                .collect();
            assert_eq!(p_analyzed.folded_keywords, p_folded);
            assert_eq!(h_analyzed.folded_keywords, h_folded);
            assert_eq!(
                has_antonym_inversion_from_analyzed(&p_analyzed, &h_analyzed),
                has_antonym_inversion_sets(&p_folded, &h_folded)
            );
        }
    }

    #[test]
    fn test_clause_helpers_and_local_verifier_parity() {
        let pairs = [
            (
                "Alice is not authorized, while Bob is authorized.",
                "Alice is authorized, while Bob is not authorized.",
            ),
            (
                "Alice authorized Bob to access the vault.",
                "Bob authorized Alice to access the vault.",
            ),
            (
                "Alice is allowed, while Bob is prohibited.",
                "Bob is allowed, while Alice is prohibited.",
            ),
            (
                "Alice is not authorized, while Bob is authorized.",
                "Bob is authorized, while Alice is not authorized.",
            ),
            ("the a an", "the a an"),
            ("", ""),
            (
                "transferencia externa exige aprovacao humana",
                "transferencia externa exige aprovacao humana",
            ),
            (
                "transferencia externa exige aprovacao humana",
                "transferencia externa exige aprovacao humana adicional",
            ),
        ];

        for (source, claim) in pairs {
            let claim_clauses = extract_clauses(claim);
            let source_clauses = extract_clauses(source);
            let neg_by_clauses = has_negation_mismatch_clauses(&claim_clauses, &source_clauses);
            assert_eq!(neg_by_clauses, has_negation_mismatch(claim, source));

            let scoped_by_clauses = neg_by_clauses
                || has_clause_antonym_or_role_inversion(&claim_clauses, &source_clauses);
            assert_eq!(
                scoped_by_clauses,
                has_scoped_negation_or_role_inversion(claim, source)
            );

            let h_words = keyword_set(claim);
            let p_words = keyword_set(source);
            assert_eq!(
                keyword_overlap_sets(&h_words, &p_words).to_bits(),
                keyword_overlap(claim, source).to_bits()
            );
        }

        // Paridade do OverlapVerifier em lote multi-evidência, preservando a primeira
        // ocorrência em caso de IDs duplicados e rejeição determinística de UnknownEvidence.
        let overlap = OverlapVerifier::default();
        let duplicate_evidence = [
            Evidence {
                id: "dup",
                text: "Sydney is the capital of New South Wales.",
            },
            Evidence {
                id: "dup",
                text: "Melbourne is in Victoria.",
            },
        ];
        let claim_first = [Claim {
            text: "Sydney is a city in New South Wales",
            evidence_id: "dup",
        }];
        assert!(overlap.verify(&claim_first, &duplicate_evidence).is_ok());

        let claim_second_only = [Claim {
            text: "Melbourne is in Victoria",
            evidence_id: "dup",
        }];
        assert!(matches!(
            overlap.verify(&claim_second_only, &duplicate_evidence),
            Err(CitationError::EntityNotInEvidence { ref entity, .. }) if entity == "Melbourne"
        ));

        let evidence_owned: Vec<(String, String)> = (0..64)
            .map(|i| {
                (
                    format!("ev-{i:03}"),
                    format!("Policy P{i:03} requires AuditToken{i:03} in Region{i:03}."),
                )
            })
            .collect();
        let evidence: Vec<Evidence<'_>> = evidence_owned
            .iter()
            .map(|(id, text)| Evidence {
                id: id.as_str(),
                text: text.as_str(),
            })
            .collect();
        let mut claims: Vec<Claim<'_>> = evidence
            .iter()
            .rev()
            .map(|chunk| Claim {
                text: chunk.text,
                evidence_id: chunk.id,
            })
            .collect();
        assert!(overlap.verify(&claims, &evidence).is_ok());

        claims.push(Claim {
            text: "Policy P000 requires AuditToken000 in Region000.",
            evidence_id: "ev-missing",
        });
        assert!(matches!(
            overlap.verify(&claims, &evidence),
            Err(CitationError::UnknownEvidence(ref id)) if id == "ev-missing"
        ));
    }

    #[test]
    fn test_canonicalize_citation_text_strips_invisibles_and_folds_confusables() {
        assert_eq!(canonicalize_citation_text("n\u{200B}ot"), "not");
        assert_eq!(canonicalize_citation_text("n\u{043E}t"), "not");
        assert_eq!(canonicalize_citation_text("p\u{0435}rmitted"), "permitted");
        assert_eq!(
            canonicalize_citation_text("\u{FF4E}\u{FF4F}\u{FF54}"),
            "not"
        );
        // Controles bidi, fillers (U+3164, U+2800), BOM, tags e seletores de variação.
        let heavily_obfuscated =
            "\u{FEFF}n\u{200D}\u{202E}\u{2060}\u{3164}\u{2800}\u{FE0F}\u{E0001}\u{E0100}ot";
        let canonical = canonicalize_citation_text(heavily_obfuscated);
        assert_eq!(canonical, "not");
        // Idempotência: f(f(x)) == f(x).
        assert_eq!(canonicalize_citation_text(&canonical), canonical);
        // Homóglifos cirílicos e gregos (incluindo palochka 'ӏ' e grego 'α/ε/ι/ο/ρ/υ/ν').
        assert_eq!(
            canonicalize_citation_text("\u{0430}\u{04CF}\u{04CF}\u{043E}w\u{0435}d"),
            "allowed"
        );
        assert_eq!(
            canonicalize_citation_text("n\u{03B5}\u{03BD}\u{03B5}r"),
            "never"
        );
        assert_eq!(
            canonicalize_citation_text("\u{03C1}\u{03B5}rm\u{03B9}tted"),
            "permitted"
        );
        assert_eq!(canonicalize_citation_text("isn\u{FF07}t"), "isn't");
        // Preserva caixa e diacríticos latinos para exatidão literal de entidades.
        assert_eq!(canonicalize_citation_text("São Paulo"), "São Paulo");
    }

    #[test]
    fn test_unicode_obfuscation_guard_edge_cases_and_overlap_verifier() {
        // Benign text: Portuguese accents, pure non-Latin tokens separated by spaces/hyphens.
        assert!(reject_suspicious_unicode("Alice não está autorizada em São Paulo.").is_ok());
        assert!(reject_suspicious_unicode("policy α-particle политика").is_ok());

        // Invisible Cf / bidi / Unicode Tags rejected with exact codepoint.
        assert_eq!(
            reject_suspicious_unicode("n\u{200B}ot"),
            Err(CitationError::SuspiciousUnicodeObfuscation { codepoint: 0x200B })
        );
        assert_eq!(
            reject_suspicious_unicode("allow \u{202E}yned"),
            Err(CitationError::SuspiciousUnicodeObfuscation { codepoint: 0x202E })
        );
        assert_eq!(
            reject_suspicious_unicode("policy\u{E0041}"),
            Err(CitationError::SuspiciousUnicodeObfuscation { codepoint: 0xE0041 })
        );

        // NFD combining mark does not reset token_scripts mask (cannot split mixed scripts).
        assert_eq!(
            reject_suspicious_unicode("na\u{0303}\u{043E}"),
            Err(CitationError::SuspiciousUnicodeObfuscation { codepoint: 0x043E })
        );

        // OverlapVerifier rejects obfuscated claim or evidence fail-closed.
        let overlap = OverlapVerifier::default();
        let clean_ev = [Evidence {
            id: "e1",
            text: "external transfer is permitted by internal security policy",
        }];
        let obfuscated_claim = [Claim {
            text: "external transfer is n\u{043E}t permitted by internal security policy",
            evidence_id: "e1",
        }];
        assert_eq!(
            overlap.verify(&obfuscated_claim, &clean_ev),
            Err(CitationError::SuspiciousUnicodeObfuscation { codepoint: 0x043E })
        );

        let obfuscated_ev = [Evidence {
            id: "e1",
            text: "external transfer is permitted by internal\u{200B} security policy",
        }];
        let clean_claim = [Claim {
            text: "external transfer is permitted by internal security policy",
            evidence_id: "e1",
        }];
        assert_eq!(
            overlap.verify(&clean_claim, &obfuscated_ev),
            Err(CitationError::SuspiciousUnicodeObfuscation { codepoint: 0x200B })
        );
    }
}
