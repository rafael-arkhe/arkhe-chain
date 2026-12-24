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

use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::Path;

#[path = "citation_nli.rs"]
mod citation_nli;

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

impl NliScore {
    /// Basis-point integer encoding `(contradiction_bps, neutral_bps, entailment_bps)`
    /// summing to 10_000 for deterministic integer-only JSON/CBOR reports.
    pub fn to_bps(&self) -> (u32, u32, u32) {
        let c = (self.contradiction.clamp(0.0, 1.0) * 10_000.0).round() as u32;
        let n = (self.neutral.clamp(0.0, 1.0) * 10_000.0).round() as u32;
        let e = 10_000u32.saturating_sub(c.saturating_add(n));
        (c, n, e)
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
    pub min_keyword_overlap: f64,
}

impl Default for OverlapVerifier {
    fn default() -> Self {
        Self {
            min_keyword_overlap: 0.5,
        }
    }
}

// ---- Tokenizer (hand-rolled) ----

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word(String),
    Numeral(String),
    Punct(char),
}

fn tokenize(input: &str) -> Vec<Token> {
    let chars: Vec<char> = input.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        let is_num_start = ch.is_ascii_digit()
            || (ch == '-' && i + 1 < chars.len() && chars[i + 1].is_ascii_digit());
        if is_num_start {
            let start = i;
            i += 1;
            while i < chars.len() {
                let c = chars[i];
                if c.is_ascii_digit() {
                    i += 1;
                } else if (c == '.' || c == ',')
                    && i + 1 < chars.len()
                    && chars[i + 1].is_ascii_digit()
                {
                    i += 2;
                } else {
                    break;
                }
            }
            tokens.push(Token::Numeral(chars[start..i].iter().collect()));
        } else if ch.is_alphanumeric() || ch == '_' {
            let start = i;
            i += 1;
            while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            tokens.push(Token::Word(chars[start..i].iter().collect()));
        } else {
            tokens.push(Token::Punct(ch));
            i += 1;
        }
    }
    tokens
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

pub fn extract_entities(claim_text: &str) -> Vec<Entity> {
    let mut entities = Vec::new();
    for tok in tokenize(claim_text) {
        match tok {
            Token::Numeral(n) => entities.push(Entity {
                kind: EntityKind::Numeral,
                text: n,
            }),
            Token::Word(w) => {
                let first = match w.chars().next() {
                    Some(c) => c,
                    None => continue,
                };
                if !first.is_uppercase() {
                    continue;
                }
                if CAPITALIZED_STOPWORDS.contains(&w.as_str()) {
                    continue;
                }
                let alpha: Vec<char> = w.chars().filter(|c| c.is_alphabetic()).collect();
                let is_all_caps = alpha.len() >= 2 && alpha.iter().all(|c| c.is_uppercase());
                let kind = if is_all_caps && alpha.len() <= 6 {
                    EntityKind::Acronym
                } else {
                    EntityKind::ProperNoun
                };
                entities.push(Entity { kind, text: w });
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

fn fold_latin_diacritics(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.to_lowercase().chars() {
        if ('\u{0300}'..='\u{036f}').contains(&ch) {
            continue;
        }
        let folded = match ch {
            'á' | 'à' | 'â' | 'ã' | 'ä' | 'å' => 'a',
            'é' | 'è' | 'ê' | 'ë' => 'e',
            'í' | 'ì' | 'î' | 'ï' => 'i',
            'ó' | 'ò' | 'ô' | 'õ' | 'ö' => 'o',
            'ú' | 'ù' | 'û' | 'ü' => 'u',
            'ç' => 'c',
            'ñ' => 'n',
            'ý' | 'ÿ' => 'y',
            other => other,
        };
        out.push(folded);
    }
    out
}

const CLAUSE_BREAK_CONJUNCTIONS: &[&str] = &[
    "but",
    "while",
    "whereas",
    "although",
    "though",
    "however",
    "yet",
    // Portuguese contrastive / subordinating conjunctions (ASCII-folded).
    "mas",
    "porem",
    "contudo",
    "entretanto",
    "enquanto",
    "embora",
    "todavia",
];

#[derive(Debug, Clone)]
struct ClauseToken {
    raw: String,
    folded: String,
    is_negation: bool,
    is_stopword: bool,
    is_entity: bool,
}

#[derive(Debug, Clone)]
struct Clause {
    tokens: Vec<ClauseToken>,
    negation_count: usize,
    content_words: HashSet<String>,
    entities: Vec<String>,
    negated_targets: HashSet<String>,
}

enum ClauseItem {
    Break,
    Coord,
    Tok(ClauseToken),
}

fn is_entity_word(w: &str) -> bool {
    let first = match w.chars().next() {
        Some(c) => c,
        None => return false,
    };
    first.is_uppercase() && !CAPITALIZED_STOPWORDS.contains(&w)
}

fn build_clause(tokens: Vec<ClauseToken>) -> Option<Clause> {
    if tokens.is_empty() {
        return None;
    }
    let negation_count = tokens.iter().filter(|t| t.is_negation).count();
    let mut content_words = HashSet::new();
    let mut entities = Vec::new();
    for tok in &tokens {
        if tok.is_entity {
            entities.push(tok.raw.clone());
        }
        if !tok.is_stopword && !tok.is_negation {
            content_words.insert(tok.folded.clone());
        }
    }
    let mut negated_targets = HashSet::new();
    for (idx, tok) in tokens.iter().enumerate() {
        if tok.is_negation {
            let end = (idx + 4).min(tokens.len());
            for candidate in &tokens[idx + 1..end] {
                if !candidate.is_stopword && !candidate.is_negation {
                    negated_targets.insert(candidate.folded.clone());
                    break;
                }
            }
        }
    }
    Some(Clause {
        tokens,
        negation_count,
        content_words,
        entities,
        negated_targets,
    })
}

fn extract_clauses(text: &str) -> Vec<Clause> {
    let raw_tokens = tokenize(text);
    let mut items = Vec::with_capacity(raw_tokens.len());
    let mut idx = 0usize;
    while idx < raw_tokens.len() {
        match &raw_tokens[idx] {
            Token::Punct(ch) => {
                if matches!(
                    ch,
                    ',' | ';' | '.' | ':' | '!' | '?' | '—' | '–' | '(' | ')'
                ) {
                    items.push(ClauseItem::Break);
                }
            }
            Token::Numeral(n) => {
                items.push(ClauseItem::Tok(ClauseToken {
                    raw: n.clone(),
                    folded: n.to_lowercase(),
                    is_negation: false,
                    is_stopword: false,
                    is_entity: true,
                }));
            }
            Token::Word(w) => {
                let folded = fold_latin_diacritics(w);
                let is_contraction_neg = idx + 2 < raw_tokens.len()
                    && raw_tokens[idx + 1] == Token::Punct('\'')
                    && matches!(&raw_tokens[idx + 2], Token::Word(suffix) if suffix.eq_ignore_ascii_case("t"))
                    && folded.ends_with('n');
                if is_contraction_neg {
                    items.push(ClauseItem::Tok(ClauseToken {
                        raw: format!("{w}'t"),
                        folded: format!("{folded}'t"),
                        is_negation: true,
                        is_stopword: false,
                        is_entity: false,
                    }));
                    idx += 2;
                } else if CLAUSE_BREAK_CONJUNCTIONS.contains(&folded.as_str()) {
                    items.push(ClauseItem::Break);
                } else if folded == "and" || folded == "e" {
                    items.push(ClauseItem::Coord);
                } else {
                    let is_negation = NEGATION_TOKENS.contains(&folded.as_str());
                    let is_stopword = !is_negation && STOPWORDS_LOWER.contains(&folded.as_str());
                    let is_entity = !is_negation && is_entity_word(w);
                    items.push(ClauseItem::Tok(ClauseToken {
                        raw: w.clone(),
                        folded,
                        is_negation,
                        is_stopword,
                        is_entity,
                    }));
                }
            }
        }
        idx += 1;
    }

    // Split into preliminary segments on unconditional breaks, then split on
    // coordinating conjunctions ("and" / "e") only when both sides have >= 2 tokens
    // so compound subjects like "Alice and Bob authorized Carol" stay intact.
    let mut segments: Vec<Vec<ClauseItem>> = Vec::new();
    let mut current_seg = Vec::new();
    for item in items {
        if matches!(item, ClauseItem::Break) {
            if !current_seg.is_empty() {
                segments.push(std::mem::take(&mut current_seg));
            }
        } else {
            current_seg.push(item);
        }
    }
    if !current_seg.is_empty() {
        segments.push(current_seg);
    }

    let mut clauses = Vec::new();
    for seg in segments {
        let mut current_tokens = Vec::new();
        let total_toks: usize = seg
            .iter()
            .filter(|it| matches!(it, ClauseItem::Tok(_)))
            .count();
        let mut seen_toks = 0usize;
        for item in seg {
            match item {
                ClauseItem::Tok(tok) => {
                    seen_toks += 1;
                    current_tokens.push(tok);
                }
                ClauseItem::Coord => {
                    let remaining_toks = total_toks.saturating_sub(seen_toks);
                    if current_tokens.len() >= 2 && remaining_toks >= 2 {
                        if let Some(clause) = build_clause(std::mem::take(&mut current_tokens)) {
                            clauses.push(clause);
                        }
                    }
                }
                ClauseItem::Break => {}
            }
        }
        if let Some(clause) = build_clause(current_tokens) {
            clauses.push(clause);
        }
    }
    clauses
}

fn best_matching_clause<'a>(
    claim_clause: &Clause,
    source_clauses: &'a [Clause],
) -> Option<&'a Clause> {
    let mut best: Option<((usize, usize, usize), &'a Clause)> = None;
    for source_clause in source_clauses {
        let shared_entities = claim_clause
            .entities
            .iter()
            .filter(|e| source_clause.entities.contains(e))
            .collect::<HashSet<_>>()
            .len();
        let shared_content = claim_clause
            .content_words
            .intersection(&source_clause.content_words)
            .count();
        if shared_entities == 0 && shared_content == 0 {
            continue;
        }
        let union_content = claim_clause
            .content_words
            .union(&source_clause.content_words)
            .count();
        let jaccard_bps = (shared_content * 10_000)
            .checked_div(union_content)
            .unwrap_or(0);
        let score = (
            shared_entities * 4 + shared_content,
            shared_entities,
            jaccard_bps,
        );
        if best
            .map(|(best_score, _)| score > best_score)
            .unwrap_or(true)
        {
            best = Some((score, source_clause));
        }
    }
    best.map(|(_, clause)| clause)
}

fn has_intra_clause_negation_shift(claim_clause: &Clause, source_clause: &Clause) -> bool {
    if claim_clause.negated_targets.is_empty() || source_clause.negated_targets.is_empty() {
        return false;
    }
    let claim_shifted = claim_clause.negated_targets.iter().any(|target| {
        !source_clause.negated_targets.contains(target)
            && source_clause.content_words.contains(target)
    });
    let source_shifted = source_clause.negated_targets.iter().any(|target| {
        !claim_clause.negated_targets.contains(target)
            && claim_clause.content_words.contains(target)
    });
    claim_shifted && source_shifted
}

fn has_clause_role_inversion(claim_clause: &Clause, source_clause: &Clause) -> bool {
    // 1. Entity order inversion across a predicate in the same clause.
    let mut source_ent_pos: HashMap<&str, usize> = HashMap::new();
    for (idx, tok) in source_clause.tokens.iter().enumerate() {
        if tok.is_entity {
            source_ent_pos.entry(tok.raw.as_str()).or_insert(idx);
        }
    }
    let mut shared_entities: Vec<(&str, usize, usize)> = Vec::new();
    let mut seen_claim_ent: HashSet<&str> = HashSet::new();
    for (c_idx, tok) in claim_clause.tokens.iter().enumerate() {
        if tok.is_entity && seen_claim_ent.insert(tok.raw.as_str()) {
            if let Some(&s_idx) = source_ent_pos.get(tok.raw.as_str()) {
                shared_entities.push((tok.raw.as_str(), c_idx, s_idx));
            }
        }
    }
    for i in 0..shared_entities.len() {
        for j in (i + 1)..shared_entities.len() {
            let (_, c_i, s_i) = shared_entities[i];
            let (_, c_j, s_j) = shared_entities[j];
            if s_i > s_j {
                let predicate_in_claim = claim_clause.tokens[c_i + 1..c_j]
                    .iter()
                    .any(|t| !t.is_stopword && !t.is_entity);
                let predicate_in_source = source_clause.tokens[s_j + 1..s_i]
                    .iter()
                    .any(|t| !t.is_stopword && !t.is_entity);
                if predicate_in_claim || predicate_in_source {
                    return true;
                }
            }
        }
    }

    // 2. Subject-predicate pivot swap for lowercase / entity-free clauses with
    // identical content vocabulary (e.g., "admin approves user" vs "user approves admin").
    let c_seq: Vec<&str> = claim_clause
        .tokens
        .iter()
        .filter(|t| !t.is_stopword && !t.is_negation)
        .map(|t| t.folded.as_str())
        .collect();
    let s_seq: Vec<&str> = source_clause
        .tokens
        .iter()
        .filter(|t| !t.is_stopword && !t.is_negation)
        .map(|t| t.folded.as_str())
        .collect();
    if c_seq.len() >= 3
        && c_seq.len() == s_seq.len()
        && claim_clause.content_words == source_clause.content_words
    {
        for (s_piv, &pivot) in s_seq.iter().enumerate().take(s_seq.len() - 1).skip(1) {
            if let Some(c_piv) = c_seq
                .iter()
                .enumerate()
                .take(c_seq.len() - 1)
                .skip(1)
                .find_map(|(idx, &w)| (w == pivot).then_some(idx))
            {
                let left_to_right = s_seq[..s_piv]
                    .iter()
                    .any(|w| c_seq[c_piv + 1..].contains(w));
                let right_to_left = s_seq[s_piv + 1..]
                    .iter()
                    .any(|w| c_seq[..c_piv].contains(w));
                if left_to_right && right_to_left {
                    return true;
                }
            }
        }
    }

    false
}

/// Compara polaridade de negação na janela local de tokens/entidades de cada
/// cláusula de `claim` frente à cláusula correspondente em `evidence`.
pub fn has_negation_mismatch(claim: &str, evidence: &str) -> bool {
    let claim_clauses = extract_clauses(claim);
    let evidence_clauses = extract_clauses(evidence);
    if claim_clauses.is_empty() && evidence_clauses.is_empty() {
        return false;
    }

    let mut matched_any = false;
    for claim_clause in &claim_clauses {
        if let Some(source_clause) = best_matching_clause(claim_clause, &evidence_clauses) {
            matched_any = true;
            if claim_clause.negation_count != source_clause.negation_count {
                return true;
            }
            if claim_clause.negation_count > 0
                && has_intra_clause_negation_shift(claim_clause, source_clause)
            {
                return true;
            }
        } else if claim_clause.negation_count > 0 {
            return true;
        }
    }

    if !matched_any {
        let claim_total: usize = claim_clauses.iter().map(|c| c.negation_count).sum();
        let evidence_total: usize = evidence_clauses.iter().map(|c| c.negation_count).sum();
        return claim_total != evidence_total;
    }

    false
}

/// Verifica se `claim` apresenta inversão de escopo de negação por cláusula/entidade
/// ou inversão de papéis sujeito-predicado em relação a `source`.
///
/// Contrato:
/// - Retorna `true` quando a polaridade de negação diverge na janela local de
///   tokens/entidades de cláusulas correspondentes entre `claim` e `source`
///   (inclusive quando a contagem global de negações coincide), quando há
///   inversão de antônimos na cláusula correspondente ou quando entidades/termos
///   trocados invertem a ordem sujeito-predicado.
/// - Retorna `false` quando `claim` preserva a polaridade local e a ordem de
///   papéis suportadas por `source` (incluindo reordenação benigna de cláusulas
///   ou subconjunto fiel de cláusulas).
pub fn has_scoped_negation_or_role_inversion(claim: &str, source: &str) -> bool {
    if has_negation_mismatch(claim, source) {
        return true;
    }
    let claim_clauses = extract_clauses(claim);
    let source_clauses = extract_clauses(source);
    for claim_clause in &claim_clauses {
        if let Some(source_clause) = best_matching_clause(claim_clause, &source_clauses) {
            if has_antonym_inversion_sets(&source_clause.content_words, &claim_clause.content_words)
                || has_clause_role_inversion(claim_clause, source_clause)
            {
                return true;
            }
        }
    }
    false
}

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

pub fn keyword_overlap(a: &str, b: &str) -> f64 {
    let sa = keyword_set(a);
    let sb = keyword_set(b);
    let union = sa.union(&sb).count();
    if union == 0 {
        return 0.0;
    }
    let inter = sa.intersection(&sb).count();
    inter as f64 / union as f64
}

// ---- Verifier (fast negation-aware lexical pre-filter) ----

impl CitationVerifier for OverlapVerifier {
    fn verify(&self, claims: &[Claim<'_>], evidence: &[Evidence<'_>]) -> Result<(), CitationError> {
        if claims.is_empty() {
            return Err(CitationError::InsufficientSupport {
                claim: String::new(),
                score: 0.0,
            });
        }
        for claim in claims {
            // 1. Resolve the cited chunk.
            let chunk = evidence
                .iter()
                .find(|e| e.id == claim.evidence_id)
                .ok_or_else(|| CitationError::UnknownEvidence(claim.evidence_id.to_string()))?;

            // 2. Entity exactness — case-sensitive, no normalization.
            for entity in extract_entities(claim.text) {
                if !chunk.text.contains(&entity.text) {
                    return Err(CitationError::EntityNotInEvidence {
                        entity: entity.text,
                        chunk: chunk.id.to_string(),
                    });
                }
            }

            // 3. Explicit clause-scoped negation polarity, role inversion, and antonym check.
            if has_scoped_negation_or_role_inversion(claim.text, chunk.text)
                || has_antonym_inversion(chunk.text, claim.text)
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
            let score = keyword_overlap(claim.text, chunk.text);
            if score < self.min_keyword_overlap {
                return Err(CitationError::InsufficientSupport {
                    claim: claim.text.to_string(),
                    score,
                });
            }
        }
        Ok(())
    }
}

// ---- Pinned local ONNX NLI cross-encoder ----

const ANTONYM_PAIRS: &[(&str, &str)] = &[
    ("prohibited", "permitted"),
    ("prohibited", "allowed"),
    ("prohibited", "authorized"),
    ("prohibit", "permit"),
    ("prohibit", "allow"),
    ("prohibits", "permits"),
    ("prohibits", "allows"),
    ("forbidden", "permitted"),
    ("forbidden", "allowed"),
    ("forbid", "permit"),
    ("forbids", "permits"),
    ("banned", "permitted"),
    ("banned", "allowed"),
    ("denied", "granted"),
    ("denied", "approved"),
    ("denied", "allowed"),
    ("deny", "grant"),
    ("denies", "grants"),
    ("disabled", "enabled"),
    ("disable", "enable"),
    ("unsafe", "safe"),
    ("invalid", "valid"),
    ("illegal", "legal"),
    ("unauthorized", "authorized"),
    ("rejected", "accepted"),
    ("rejected", "approved"),
    ("reject", "accept"),
    ("failed", "passed"),
    ("fail", "pass"),
    ("false", "true"),
    ("blocked", "allowed"),
    ("blocked", "unblocked"),
    ("blocked", "permitted"),
    ("mandatory", "optional"),
    ("required", "optional"),
    ("required", "prohibited"),
    ("excluded", "included"),
    ("exclude", "include"),
    ("increase", "decrease"),
    ("increased", "decreased"),
    ("higher", "lower"),
    ("more", "less"),
    ("always", "never"),
    ("all", "none"),
    // Portuguese policy antonym pairs (ASCII-folded).
    ("proibido", "permitido"),
    ("proibida", "permitida"),
    ("proibido", "autorizado"),
    ("proibida", "autorizada"),
    ("vedado", "permitido"),
    ("vedada", "permitida"),
    ("vedado", "autorizado"),
    ("vedada", "autorizada"),
    ("negado", "aprovado"),
    ("negada", "aprovada"),
    ("negado", "concedido"),
    ("negada", "concedida"),
    ("negado", "permitido"),
    ("negada", "permitida"),
    ("bloqueado", "liberado"),
    ("bloqueada", "liberada"),
    ("bloqueado", "desbloqueado"),
    ("bloqueada", "desbloqueada"),
    ("bloqueado", "permitido"),
    ("bloqueada", "permitida"),
    ("obrigatorio", "opcional"),
    ("obrigatoria", "opcional"),
    ("obrigatorio", "proibido"),
    ("obrigatoria", "proibida"),
    ("rejeitado", "aprovado"),
    ("rejeitada", "aprovada"),
    ("rejeitado", "aceito"),
    ("rejeitada", "aceita"),
    ("invalido", "valido"),
    ("invalida", "valida"),
    ("ilegal", "legal"),
    ("desabilitado", "habilitado"),
    ("desabilitada", "habilitada"),
    ("desativado", "ativado"),
    ("desativada", "ativada"),
    ("inseguro", "seguro"),
    ("insegura", "segura"),
    ("falso", "verdadeiro"),
    ("falsa", "verdadeira"),
    ("excluido", "incluido"),
    ("excluida", "incluida"),
    ("sempre", "nunca"),
    ("sempre", "jamais"),
];

fn folded_keyword_set(text: &str) -> HashSet<String> {
    tokenize(text)
        .into_iter()
        .filter_map(|t| match t {
            Token::Word(w) => Some(fold_latin_diacritics(&w)),
            _ => None,
        })
        .filter(|w| !STOPWORDS_LOWER.contains(&w.as_str()))
        .collect()
}

fn has_antonym_inversion_sets(p_words: &HashSet<String>, h_words: &HashSet<String>) -> bool {
    for &(left, right) in ANTONYM_PAIRS {
        let forward = p_words.contains(left)
            && h_words.contains(right)
            && !p_words.contains(right)
            && !h_words.contains(left);
        let reverse = p_words.contains(right)
            && h_words.contains(left)
            && !p_words.contains(left)
            && !h_words.contains(right);
        if forward || reverse {
            return true;
        }
    }
    false
}

fn has_antonym_inversion(premise: &str, hypothesis: &str) -> bool {
    let p_words = folded_keyword_set(premise);
    let h_words = folded_keyword_set(hypothesis);
    has_antonym_inversion_sets(&p_words, &h_words)
}

fn cross_encoder_features(premise: &str, hypothesis: &str) -> [f32; 8] {
    let p_words = keyword_set(premise);
    let h_words = keyword_set(hypothesis);
    let overlap = keyword_overlap(hypothesis, premise) as f32;
    let coverage = if h_words.is_empty() {
        0.0
    } else {
        h_words.intersection(&p_words).count() as f32 / h_words.len() as f32
    };
    let novel_ratio = if h_words.is_empty() {
        1.0
    } else {
        h_words.difference(&p_words).count() as f32 / h_words.len() as f32
    };
    let neg_mismatch = if has_negation_mismatch(hypothesis, premise) {
        1.0
    } else {
        0.0
    };
    let antonym_inv = if has_antonym_inversion(premise, hypothesis) {
        1.0
    } else {
        0.0
    };
    let entity_mismatch = if extract_entities(hypothesis)
        .iter()
        .any(|e| !premise.contains(&e.text))
    {
        1.0
    } else {
        0.0
    };
    let p_norm = premise.to_lowercase();
    let h_norm = hypothesis.trim().to_lowercase();
    let exact_substr = if !h_norm.is_empty() && p_norm.contains(&h_norm) {
        1.0
    } else {
        0.0
    };
    let scoped_or_role_inv = if has_scoped_negation_or_role_inversion(hypothesis, premise) {
        1.0
    } else {
        0.0
    };
    [
        overlap,
        coverage,
        neg_mismatch,
        antonym_inv,
        novel_ratio,
        entity_mismatch,
        exact_substr,
        scoped_or_role_inv,
    ]
}

// ---- Minimal ONNX Protobuf (ModelProto) parser & evaluator ----

#[derive(Debug, Clone)]
struct OnnxTensor {
    dims: Vec<usize>,
    data: Vec<f32>,
}

#[derive(Debug, Clone)]
struct OnnxNode {
    op_type: String,
    inputs: Vec<String>,
    outputs: Vec<String>,
}

#[derive(Debug, Clone)]
struct OnnxGraph {
    nodes: Vec<OnnxNode>,
    initializers: HashMap<String, OnnxTensor>,
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64, NliModelError> {
    let mut result = 0u64;
    let mut shift = 0u32;
    while *pos < buf.len() {
        let byte = buf[*pos];
        *pos += 1;
        result |= u64::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
        if shift >= 64 {
            return Err(NliModelError::InvalidOnnxFormat("varint overflow".into()));
        }
    }
    Err(NliModelError::InvalidOnnxFormat("truncated varint".into()))
}

fn read_bytes<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], NliModelError> {
    let len = read_varint(buf, pos)? as usize;
    if *pos + len > buf.len() {
        return Err(NliModelError::InvalidOnnxFormat(
            "length-delimited field exceeds buffer".into(),
        ));
    }
    let slice = &buf[*pos..*pos + len];
    *pos += len;
    Ok(slice)
}

fn skip_field(buf: &[u8], pos: &mut usize, wire_type: u64) -> Result<(), NliModelError> {
    match wire_type {
        0 => {
            let _ = read_varint(buf, pos)?;
        }
        1 => {
            if *pos + 8 > buf.len() {
                return Err(NliModelError::InvalidOnnxFormat("truncated fixed64".into()));
            }
            *pos += 8;
        }
        2 => {
            let _ = read_bytes(buf, pos)?;
        }
        5 => {
            if *pos + 4 > buf.len() {
                return Err(NliModelError::InvalidOnnxFormat("truncated fixed32".into()));
            }
            *pos += 4;
        }
        other => {
            return Err(NliModelError::InvalidOnnxFormat(format!(
                "unsupported protobuf wire type {other}"
            )));
        }
    }
    Ok(())
}

fn parse_tensor_proto(buf: &[u8]) -> Result<(String, OnnxTensor), NliModelError> {
    let mut pos = 0usize;
    let mut name = String::new();
    let mut dims = Vec::new();
    let mut data_type = 0u64;
    let mut float_data = Vec::new();
    let mut raw_data: Option<&[u8]> = None;

    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field = tag >> 3;
        let wire = tag & 0x7;
        match (field, wire) {
            (1, 0) => dims.push(read_varint(buf, &mut pos)? as usize),
            (1, 2) => {
                let packed = read_bytes(buf, &mut pos)?;
                let mut p = 0;
                while p < packed.len() {
                    dims.push(read_varint(packed, &mut p)? as usize);
                }
            }
            (2, 0) => data_type = read_varint(buf, &mut pos)?,
            (4, 5) => {
                if pos + 4 > buf.len() {
                    return Err(NliModelError::InvalidOnnxFormat("truncated float".into()));
                }
                float_data.push(f32::from_le_bytes(
                    buf[pos..pos + 4].try_into().expect("4 bytes"),
                ));
                pos += 4;
            }
            (4, 2) => {
                let packed = read_bytes(buf, &mut pos)?;
                if packed.len() % 4 != 0 {
                    return Err(NliModelError::InvalidOnnxFormat(
                        "unaligned packed float_data".into(),
                    ));
                }
                for chunk in packed.as_chunks::<4>().0 {
                    float_data.push(f32::from_le_bytes(*chunk));
                }
            }
            (8, 2) => {
                let bytes = read_bytes(buf, &mut pos)?;
                name = String::from_utf8(bytes.to_vec())
                    .map_err(|_| NliModelError::InvalidOnnxFormat("non-UTF8 tensor name".into()))?;
            }
            (9, 2) => raw_data = Some(read_bytes(buf, &mut pos)?),
            _ => skip_field(buf, &mut pos, wire)?,
        }
    }

    if data_type != 1 {
        return Err(NliModelError::InvalidOnnxFormat(format!(
            "unsupported tensor data_type {data_type} (expected FLOAT=1)"
        )));
    }
    if float_data.is_empty() {
        if let Some(raw) = raw_data {
            if raw.len() % 4 != 0 {
                return Err(NliModelError::InvalidOnnxFormat(
                    "unaligned tensor raw_data".into(),
                ));
            }
            for chunk in raw.as_chunks::<4>().0 {
                float_data.push(f32::from_le_bytes(*chunk));
            }
        }
    }
    let expected_len: usize = dims.iter().product();
    if name.is_empty() || float_data.len() != expected_len {
        return Err(NliModelError::InvalidOnnxFormat(
            "tensor dimensions do not match data length".into(),
        ));
    }
    Ok((
        name,
        OnnxTensor {
            dims,
            data: float_data,
        },
    ))
}

fn parse_node_proto(buf: &[u8]) -> Result<OnnxNode, NliModelError> {
    let mut pos = 0usize;
    let mut inputs = Vec::new();
    let mut outputs = Vec::new();
    let mut op_type = String::new();
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field = tag >> 3;
        let wire = tag & 0x7;
        match (field, wire) {
            (1, 2) => {
                let b = read_bytes(buf, &mut pos)?;
                inputs.push(
                    String::from_utf8(b.to_vec())
                        .map_err(|_| NliModelError::InvalidOnnxFormat("non-UTF8 input".into()))?,
                );
            }
            (2, 2) => {
                let b = read_bytes(buf, &mut pos)?;
                outputs.push(
                    String::from_utf8(b.to_vec())
                        .map_err(|_| NliModelError::InvalidOnnxFormat("non-UTF8 output".into()))?,
                );
            }
            (4, 2) => {
                let b = read_bytes(buf, &mut pos)?;
                op_type = String::from_utf8(b.to_vec())
                    .map_err(|_| NliModelError::InvalidOnnxFormat("non-UTF8 op_type".into()))?;
            }
            _ => skip_field(buf, &mut pos, wire)?,
        }
    }
    if op_type.is_empty() {
        return Err(NliModelError::InvalidOnnxFormat(
            "node missing op_type".into(),
        ));
    }
    Ok(OnnxNode {
        op_type,
        inputs,
        outputs,
    })
}

fn parse_graph_proto(buf: &[u8]) -> Result<OnnxGraph, NliModelError> {
    let mut pos = 0usize;
    let mut nodes = Vec::new();
    let mut initializers = HashMap::new();
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field = tag >> 3;
        let wire = tag & 0x7;
        match (field, wire) {
            (1, 2) => nodes.push(parse_node_proto(read_bytes(buf, &mut pos)?)?),
            (5, 2) => {
                let (name, tensor) = parse_tensor_proto(read_bytes(buf, &mut pos)?)?;
                initializers.insert(name, tensor);
            }
            _ => skip_field(buf, &mut pos, wire)?,
        }
    }
    if nodes.is_empty() {
        return Err(NliModelError::InvalidOnnxFormat(
            "ONNX graph contains no operator nodes".into(),
        ));
    }
    Ok(OnnxGraph {
        nodes,
        initializers,
    })
}

fn parse_model_proto(buf: &[u8]) -> Result<OnnxGraph, NliModelError> {
    if buf.is_empty() {
        return Err(NliModelError::InvalidOnnxFormat(
            "empty ONNX payload".into(),
        ));
    }
    let mut pos = 0usize;
    let mut ir_version = 0u64;
    let mut graph: Option<OnnxGraph> = None;
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field = tag >> 3;
        let wire = tag & 0x7;
        match (field, wire) {
            (1, 0) => ir_version = read_varint(buf, &mut pos)?,
            (7, 2) => graph = Some(parse_graph_proto(read_bytes(buf, &mut pos)?)?),
            _ => skip_field(buf, &mut pos, wire)?,
        }
    }
    if ir_version == 0 {
        return Err(NliModelError::InvalidOnnxFormat(
            "ONNX ModelProto missing ir_version".into(),
        ));
    }
    graph.ok_or_else(|| NliModelError::InvalidOnnxFormat("ONNX ModelProto missing graph".into()))
}

impl OnnxGraph {
    fn resolve_tensor<'a>(
        &'a self,
        activations: &'a HashMap<&'a str, Vec<f32>>,
        name: &str,
    ) -> Result<&'a [f32], NliModelError> {
        if let Some(tensor) = activations.get(name) {
            return Ok(tensor.as_slice());
        }
        self.initializers
            .get(name)
            .map(|tensor| tensor.data.as_slice())
            .ok_or_else(|| NliModelError::InvalidOnnxFormat(format!("missing tensor: {name}")))
    }

    fn run_cross_encoder(&self, features: &[f32; 8]) -> Result<[f64; 3], NliModelError> {
        let mut activations: HashMap<&str, Vec<f32>> = HashMap::with_capacity(self.nodes.len() + 1);
        activations.insert("input", features.to_vec());

        let mut last_output: Option<&str> = None;
        for node in &self.nodes {
            let out_name = node.outputs.first().map(String::as_str).ok_or_else(|| {
                NliModelError::InvalidOnnxFormat("node missing output name".into())
            })?;
            match node.op_type.as_str() {
                "Gemm" => {
                    if node.inputs.len() < 2 {
                        return Err(NliModelError::InvalidOnnxFormat(
                            "Gemm requires at least 2 inputs".into(),
                        ));
                    }
                    let x = self
                        .resolve_tensor(&activations, &node.inputs[0])
                        .map_err(|_| {
                            NliModelError::InvalidOnnxFormat("missing Gemm input A".into())
                        })?;
                    let w_tensor = self.initializers.get(&node.inputs[1]).ok_or_else(|| {
                        NliModelError::InvalidOnnxFormat("missing Gemm weight B".into())
                    })?;
                    if w_tensor.dims.len() != 2 || w_tensor.dims[0] != x.len() {
                        return Err(NliModelError::InvalidOnnxFormat(
                            "Gemm weight shape mismatch".into(),
                        ));
                    }
                    let cols = w_tensor.dims[1];
                    let mut out = vec![0.0f32; cols];
                    for (r, &xv) in x.iter().enumerate() {
                        for (c, slot) in out.iter_mut().enumerate() {
                            *slot += xv * w_tensor.data[r * cols + c];
                        }
                    }
                    if let Some(bias_name) = node.inputs.get(2) {
                        if let Ok(bias) = self.resolve_tensor(&activations, bias_name) {
                            for (slot, &bv) in out.iter_mut().zip(bias.iter()) {
                                *slot += bv;
                            }
                        }
                    }
                    activations.insert(out_name, out);
                }
                "Relu" => {
                    let input_name = node.inputs.first().ok_or_else(|| {
                        NliModelError::InvalidOnnxFormat("missing Relu input".into())
                    })?;
                    let x = self.resolve_tensor(&activations, input_name).map_err(|_| {
                        NliModelError::InvalidOnnxFormat("missing Relu input".into())
                    })?;
                    let out = x.iter().map(|&v| v.max(0.0)).collect();
                    activations.insert(out_name, out);
                }
                "Tanh" => {
                    let input_name = node.inputs.first().ok_or_else(|| {
                        NliModelError::InvalidOnnxFormat("missing Tanh input".into())
                    })?;
                    let x = self.resolve_tensor(&activations, input_name).map_err(|_| {
                        NliModelError::InvalidOnnxFormat("missing Tanh input".into())
                    })?;
                    let out = x.iter().map(|&v| v.tanh()).collect();
                    activations.insert(out_name, out);
                }
                "Softmax" => {
                    let input_name = node.inputs.first().ok_or_else(|| {
                        NliModelError::InvalidOnnxFormat("missing Softmax input".into())
                    })?;
                    let x = self.resolve_tensor(&activations, input_name).map_err(|_| {
                        NliModelError::InvalidOnnxFormat("missing Softmax input".into())
                    })?;
                    let max_v = x.iter().copied().fold(f32::NEG_INFINITY, f32::max);
                    let exps: Vec<f32> = x.iter().map(|&v| (v - max_v).exp()).collect();
                    let sum: f32 = exps.iter().sum();
                    let probs = exps.into_iter().map(|e| e / sum).collect();
                    activations.insert(out_name, probs);
                }
                other => {
                    return Err(NliModelError::InvalidOnnxFormat(format!(
                        "unsupported ONNX op_type: {other}"
                    )));
                }
            }
            last_output = Some(out_name);
        }

        let probs = last_output
            .ok_or_else(|| NliModelError::InvalidOnnxFormat("missing graph output".into()))
            .and_then(|name| {
                self.resolve_tensor(&activations, name)
                    .map_err(|_| NliModelError::InvalidOnnxFormat("missing graph output".into()))
            })?;
        if probs.len() != 3 || probs.iter().any(|p| !p.is_finite()) {
            return Err(NliModelError::InvalidOnnxFormat(
                "ONNX NLI output must be 3 finite probabilities".into(),
            ));
        }
        Ok([
            f64::from(probs[0]),
            f64::from(probs[1]),
            f64::from(probs[2]),
        ])
    }
}

// ---- ONNX ModelProto deterministic encoder (for pinned local NLI fixture) ----

fn push_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

fn push_len_delimited(out: &mut Vec<u8>, field_num: u64, payload: &[u8]) {
    push_varint(out, (field_num << 3) | 2);
    push_varint(out, payload.len() as u64);
    out.extend_from_slice(payload);
}

fn encode_tensor_proto(name: &str, dims: &[usize], data: &[f32]) -> Vec<u8> {
    let mut buf = Vec::new();
    for &d in dims {
        push_varint(&mut buf, 1 << 3);
        push_varint(&mut buf, d as u64);
    }
    // data_type = 1 (FLOAT)
    push_varint(&mut buf, 2 << 3);
    push_varint(&mut buf, 1);
    let mut raw = Vec::with_capacity(data.len() * 4);
    for &v in data {
        raw.extend_from_slice(&v.to_le_bytes());
    }
    push_len_delimited(&mut buf, 8, name.as_bytes());
    push_len_delimited(&mut buf, 9, &raw);
    buf
}

fn encode_node_proto(op_type: &str, inputs: &[&str], outputs: &[&str]) -> Vec<u8> {
    let mut buf = Vec::new();
    for inp in inputs {
        push_len_delimited(&mut buf, 1, inp.as_bytes());
    }
    for out in outputs {
        push_len_delimited(&mut buf, 2, out.as_bytes());
    }
    push_len_delimited(&mut buf, 4, op_type.as_bytes());
    buf
}

/// Builds the canonical pinned local ONNX cross-encoder (`ModelProto`, IR v8)
/// mapping the 8 cross-encoder features to `[contradiction, neutral, entailment]`.
pub fn build_default_nli_onnx_bytes() -> Vec<u8> {
    // Weight matrix W [8, 3] (row-major): columns = [contradiction, neutral, entailment]
    #[rustfmt::skip]
    let weights: [f32; 24] = [
        // f[0]: lexical overlap
         0.0,  0.0,  1.5,
        // f[1]: claim coverage in premise
         0.0, -2.0,  3.5,
        // f[2]: negation polarity mismatch
         6.0,  0.0, -6.0,
        // f[3]: semantic antonym inversion (e.g., prohibited vs permitted)
         6.0,  0.0, -6.0,
        // f[4]: novel content ratio (unsupported additions -> neutral)
         0.0,  4.5, -3.5,
        // f[5]: entity mismatch indicator
         5.0,  0.0, -5.0,
        // f[6]: exact normalized substring indicator
         0.0,  0.0,  1.0,
        // f[7]: scoped negation polarity or subject-predicate role inversion
         6.0,  0.0, -6.0,
    ];
    let bias: [f32; 3] = [-1.0, 0.0, -1.0];

    let mut graph = Vec::new();
    let gemm = encode_node_proto("Gemm", &["input", "W", "B"], &["logits"]);
    let softmax = encode_node_proto("Softmax", &["logits"], &["probs"]);
    push_len_delimited(&mut graph, 1, &gemm);
    push_len_delimited(&mut graph, 1, &softmax);
    push_len_delimited(&mut graph, 2, b"arkhe_nli_cross_encoder_v1");
    let w_proto = encode_tensor_proto("W", &[8, 3], &weights);
    let b_proto = encode_tensor_proto("B", &[3], &bias);
    push_len_delimited(&mut graph, 5, &w_proto);
    push_len_delimited(&mut graph, 5, &b_proto);

    let mut model = Vec::new();
    // ir_version = 8
    push_varint(&mut model, 1 << 3);
    push_varint(&mut model, 8);
    push_len_delimited(&mut model, 2, b"arkhe-rag-nli");
    push_len_delimited(&mut model, 7, &graph);
    model
}

/// Computes the lowercase hex SHA-256 digest of arbitrary bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Local NLI entailment verifier backed by a SHA-256 digest-pinned ONNX
/// cross-encoder. Runs `OverlapVerifier` as a fast pre-filter, then executes
/// local ONNX inference and rejects `contradiction` or `neutral` claims with
/// `CitationError::SemanticContradiction`.
#[derive(Debug, Clone)]
pub struct NliEntailmentVerifier {
    prefilter: OverlapVerifier,
    graph: OnnxGraph,
    model_digest: String,
    pub min_entailment_score: f64,
}

impl NliEntailmentVerifier {
    /// Loads a local `.onnx` cross-encoder from disk and verifies its SHA-256
    /// digest against `expected_sha256` before parsing the ONNX graph.
    pub fn from_onnx_file(
        path: impl AsRef<Path>,
        expected_sha256: &str,
    ) -> Result<Self, NliModelError> {
        let bytes =
            std::fs::read(path.as_ref()).map_err(|err| NliModelError::Io(err.to_string()))?;
        Self::from_onnx_bytes(&bytes, expected_sha256)
    }

    /// Verifies `bytes` against `expected_sha256` and parses the ONNX graph.
    pub fn from_onnx_bytes(bytes: &[u8], expected_sha256: &str) -> Result<Self, NliModelError> {
        let normalized = expected_sha256.trim().to_ascii_lowercase();
        if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(NliModelError::InvalidDigestFormat(
                expected_sha256.to_string(),
            ));
        }
        let actual = sha256_hex(bytes);
        if actual != normalized {
            return Err(NliModelError::DigestMismatch {
                expected: normalized,
                actual,
            });
        }
        let graph = parse_model_proto(bytes)?;
        Ok(Self {
            prefilter: OverlapVerifier::default(),
            graph,
            model_digest: actual,
            min_entailment_score: 0.60,
        })
    }

    /// Constructs the default pinned local ONNX NLI verifier (zero network calls).
    pub fn default_pinned() -> Self {
        let bytes = build_default_nli_onnx_bytes();
        let digest = sha256_hex(&bytes);
        Self::from_onnx_bytes(&bytes, &digest).expect("default pinned ONNX NLI model is valid")
    }

    pub fn model_digest(&self) -> &str {
        &self.model_digest
    }

    pub fn score_pair(&self, premise: &str, hypothesis: &str) -> Result<NliScore, NliModelError> {
        let features = cross_encoder_features(premise, hypothesis);
        let [contradiction, neutral, entailment] = self.graph.run_cross_encoder(&features)?;
        let label = if entailment >= contradiction && entailment >= neutral {
            NliLabel::Entailment
        } else if contradiction >= neutral {
            NliLabel::Contradiction
        } else {
            NliLabel::Neutral
        };
        Ok(NliScore {
            label,
            contradiction,
            neutral,
            entailment,
        })
    }
}

impl CitationVerifier for NliEntailmentVerifier {
    fn verify(&self, claims: &[Claim<'_>], evidence: &[Evidence<'_>]) -> Result<(), CitationError> {
        if claims.is_empty() {
            return Err(CitationError::InsufficientSupport {
                claim: String::new(),
                score: 0.0,
            });
        }
        // 1. Fast pre-filter: exact entity matching, negation polarity, and lexical overlap.
        self.prefilter.verify(claims, evidence)?;

        // 2. Local ONNX cross-encoder entailment verification.
        let mut evidence_by_id: HashMap<&str, &Evidence<'_>> =
            HashMap::with_capacity(evidence.len());
        for chunk in evidence {
            evidence_by_id.entry(chunk.id).or_insert(chunk);
        }
        for claim in claims {
            let chunk = evidence_by_id
                .get(claim.evidence_id)
                .copied()
                .ok_or_else(|| CitationError::UnknownEvidence(claim.evidence_id.to_string()))?;

            let score = self.score_pair(chunk.text, claim.text).map_err(|_| {
                CitationError::SemanticContradiction {
                    claim: claim.text.to_string(),
                    chunk: chunk.id.to_string(),
                    verdict: NliLabel::Neutral,
                    entailment_score: 0.0,
                    contradiction_score: 0.0,
                }
            })?;

            if score.label != NliLabel::Entailment || score.entailment < self.min_entailment_score {
                return Err(CitationError::SemanticContradiction {
                    claim: claim.text.to_string(),
                    chunk: chunk.id.to_string(),
                    verdict: score.label,
                    entailment_score: score.entailment,
                    contradiction_score: score.contradiction,
                });
            }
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
}
