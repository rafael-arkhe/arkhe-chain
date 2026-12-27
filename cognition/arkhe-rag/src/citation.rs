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

use std::collections::{HashMap, HashSet};

#[path = "citation_nli.rs"]
mod citation_nli;

pub use citation_nli::{build_default_nli_onnx_bytes, sha256_hex, NliEntailmentVerifier};
use citation_nli::{has_antonym_inversion, has_antonym_inversion_sets};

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

fn has_negation_mismatch_clauses(claim_clauses: &[Clause], evidence_clauses: &[Clause]) -> bool {
    if claim_clauses.is_empty() && evidence_clauses.is_empty() {
        return false;
    }

    let mut matched_any = false;
    for claim_clause in claim_clauses {
        if let Some(source_clause) = best_matching_clause(claim_clause, evidence_clauses) {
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

fn has_clause_antonym_or_role_inversion(
    claim_clauses: &[Clause],
    source_clauses: &[Clause],
) -> bool {
    for claim_clause in claim_clauses {
        if let Some(source_clause) = best_matching_clause(claim_clause, source_clauses) {
            if has_antonym_inversion_sets(&source_clause.content_words, &claim_clause.content_words)
                || has_clause_role_inversion(claim_clause, source_clause)
            {
                return true;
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
    has_negation_mismatch_clauses(&claim_clauses, &evidence_clauses)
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
    let claim_clauses = extract_clauses(claim);
    let source_clauses = extract_clauses(source);
    has_negation_mismatch_clauses(&claim_clauses, &source_clauses)
        || has_clause_antonym_or_role_inversion(&claim_clauses, &source_clauses)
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

fn keyword_overlap_sets(sa: &HashSet<String>, sb: &HashSet<String>) -> f64 {
    let inter = sa.intersection(sb).count();
    let union = sa.len() + sb.len() - inter;
    if union == 0 {
        return 0.0;
    }
    inter as f64 / union as f64
}

pub fn keyword_overlap(a: &str, b: &str) -> f64 {
    let sa = keyword_set(a);
    let sb = keyword_set(b);
    keyword_overlap_sets(&sa, &sb)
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
        let mut evidence_by_id: HashMap<&str, &Evidence<'_>> =
            HashMap::with_capacity(evidence.len());
        for chunk in evidence {
            evidence_by_id.entry(chunk.id).or_insert(chunk);
        }
        for claim in claims {
            // 1. Resolve the cited chunk.
            let chunk = evidence_by_id
                .get(claim.evidence_id)
                .copied()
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
}
