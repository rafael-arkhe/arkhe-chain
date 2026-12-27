//! Motor de normalização de diacríticos, extração de cláusulas, inversão de
//! polaridade/negação e inversão sujeito-predicado para verificação de citações
//! (AKG-CITE-0001 / AKG-CITE-0002).

use std::collections::{HashMap, HashSet};

use super::{
    canonicalize_citation_text, classify_word_entity, fold_citation_char,
    has_antonym_inversion_sets, is_invisible_citation_char, tokenize, tokenize_canonical, Entity,
    EntityKind, Evidence, Token, CAPITALIZED_STOPWORDS, NEGATION_TOKENS, STOPWORDS_LOWER,
};

#[inline]
fn fold_latin_diacritic_char(ch: char) -> char {
    match ch {
        'á' | 'à' | 'â' | 'ã' | 'ä' | 'å' => 'a',
        'é' | 'è' | 'ê' | 'ë' => 'e',
        'í' | 'ì' | 'î' | 'ï' => 'i',
        'ó' | 'ò' | 'ô' | 'õ' | 'ö' => 'o',
        'ú' | 'ù' | 'û' | 'ü' => 'u',
        'ç' => 'c',
        'ñ' => 'n',
        'ý' | 'ÿ' => 'y',
        other => other,
    }
}

/// Canonicaliza um token léxico em passagem única O(N) para comparação de negação,
/// antônimos, stopwords e cláusulas: remove invisíveis e marcas combinantes
/// (`U+0300..=U+036F`), dobra fullwidth e homóglifos cirílicos/gregos, converte
/// para minúsculas e dobra diacríticos latinos básicos para ASCII.
pub(super) fn canonicalize_lexical_token(input: &str) -> String {
    if input.is_ascii() {
        return input.to_ascii_lowercase();
    }
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if is_invisible_citation_char(ch) || ('\u{0300}'..='\u{036f}').contains(&ch) {
            continue;
        }
        let folded = fold_citation_char(ch);
        for lower in folded.to_lowercase() {
            out.push(fold_latin_diacritic_char(lower));
        }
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
pub(super) struct Clause {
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

/// Representação interna pré-analisada de texto (claim ou chunk de evidência)
/// computada em passagem única sobre os tokens para reuso entre
/// `OverlapVerifier`, `NliEntailmentVerifier` e `cross_encoder_features`.
#[derive(Debug, Clone)]
pub(super) struct AnalyzedText {
    pub(super) entities: Vec<Entity>,
    pub(super) keywords: HashSet<String>,
    pub(super) folded_keywords: HashSet<String>,
    clauses: Vec<Clause>,
    pub(super) lowercased: String,
}

impl AnalyzedText {
    pub(super) fn new(text: &str) -> Self {
        let canonical = canonicalize_citation_text(text);
        let raw_tokens = tokenize_canonical(&canonical);
        let mut entities = Vec::new();
        let mut keywords = HashSet::new();
        let mut folded_keywords = HashSet::new();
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
                    entities.push(Entity {
                        kind: EntityKind::Numeral,
                        text: n.clone(),
                    });
                    items.push(ClauseItem::Tok(ClauseToken {
                        raw: n.clone(),
                        folded: n.to_lowercase(),
                        is_negation: false,
                        is_stopword: false,
                        is_entity: true,
                    }));
                }
                Token::Word(w) => {
                    if let Some(entity) = classify_word_entity(w) {
                        entities.push(entity);
                    }
                    let lower = w.to_lowercase();
                    let folded = canonicalize_lexical_token(&lower);
                    if !STOPWORDS_LOWER.contains(&lower.as_str()) {
                        keywords.insert(lower);
                    }
                    if !STOPWORDS_LOWER.contains(&folded.as_str()) {
                        folded_keywords.insert(folded.clone());
                    }

                    let is_contraction_neg = idx + 2 < raw_tokens.len()
                        && raw_tokens[idx + 1] == Token::Punct('\'')
                        && matches!(&raw_tokens[idx + 2], Token::Word(suffix) if suffix.eq_ignore_ascii_case("t"))
                        && folded.ends_with('n');
                    if is_contraction_neg {
                        if let Token::Word(suffix) = &raw_tokens[idx + 2] {
                            if let Some(entity) = classify_word_entity(suffix) {
                                entities.push(entity);
                            }
                            let suffix_lower = suffix.to_lowercase();
                            let suffix_folded = canonicalize_lexical_token(&suffix_lower);
                            if !STOPWORDS_LOWER.contains(&suffix_lower.as_str()) {
                                keywords.insert(suffix_lower);
                            }
                            if !STOPWORDS_LOWER.contains(&suffix_folded.as_str()) {
                                folded_keywords.insert(suffix_folded);
                            }
                        }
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
                        let is_stopword =
                            !is_negation && STOPWORDS_LOWER.contains(&folded.as_str());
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

        let clauses = build_clauses_from_items(items);
        let lowercased = canonical.to_lowercase();

        Self {
            entities,
            keywords,
            folded_keywords,
            clauses,
            lowercased,
        }
    }
}

pub(super) fn build_evidence_cache<'a, 'b>(
    evidence: &'b [Evidence<'a>],
) -> HashMap<&'a str, (&'b Evidence<'a>, Option<AnalyzedText>)> {
    let mut cache: HashMap<&'a str, (&'b Evidence<'a>, Option<AnalyzedText>)> =
        HashMap::with_capacity(evidence.len());
    for chunk in evidence {
        cache.entry(chunk.id).or_insert((chunk, None));
    }
    cache
}

fn build_clauses_from_items(items: Vec<ClauseItem>) -> Vec<Clause> {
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

pub(super) fn extract_clauses(text: &str) -> Vec<Clause> {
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
                let folded = canonicalize_lexical_token(w);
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

    build_clauses_from_items(items)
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

pub(super) fn has_negation_mismatch_clauses(
    claim_clauses: &[Clause],
    evidence_clauses: &[Clause],
) -> bool {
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

pub(super) fn has_negation_mismatch_from_analyzed(
    claim: &AnalyzedText,
    evidence: &AnalyzedText,
) -> bool {
    has_negation_mismatch_clauses(&claim.clauses, &evidence.clauses)
}

pub(super) fn has_clause_antonym_or_role_inversion(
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

pub(super) fn has_clause_antonym_or_role_inversion_from_analyzed(
    claim: &AnalyzedText,
    source: &AnalyzedText,
) -> bool {
    has_clause_antonym_or_role_inversion(&claim.clauses, &source.clauses)
}

pub(super) fn has_scoped_negation_or_role_inversion_from_analyzed(
    claim: &AnalyzedText,
    source: &AnalyzedText,
) -> bool {
    has_negation_mismatch_from_analyzed(claim, source)
        || has_clause_antonym_or_role_inversion_from_analyzed(claim, source)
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
    let claim_analyzed = AnalyzedText::new(claim);
    let source_analyzed = AnalyzedText::new(source);
    has_scoped_negation_or_role_inversion_from_analyzed(&claim_analyzed, &source_analyzed)
}
