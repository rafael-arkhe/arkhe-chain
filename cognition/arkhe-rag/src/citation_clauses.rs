//! Motor de normalização de diacríticos, extração de cláusulas, inversão de
//! polaridade/negação e inversão sujeito-predicado para verificação de citações
//! (AKG-CITE-0001 / AKG-CITE-0002).

use std::collections::{HashMap, HashSet};

use super::{Clause, Entity, Evidence};

/// Representação interna pré-analisada de texto (claim ou chunk de evidência)
/// computada em passagem única sobre os tokens para reuso entre
/// `OverlapVerifier`, `NliEntailmentVerifier` e `cross_encoder_features`.
#[derive(Debug, Clone)]
pub(super) struct AnalyzedText {
    pub(super) entities: Vec<Entity>,
    pub(super) keywords: HashSet<String>,
    pub(super) folded_keywords: HashSet<String>,
    pub(super) clauses: Vec<Clause>,
    pub(super) lowercased: String,
}

impl AnalyzedText {
    pub(super) fn new(text: &str) -> Self {
        super::analyze_text_impl(text)
    }
}

pub(super) fn build_evidence_cache<'a, 'b>(
    evidence: &'b [Evidence<'a>],
) -> HashMap<&'a str, (&'b Evidence<'a>, Option<AnalyzedText>)> {
    super::build_evidence_cache_impl(evidence)
}

pub(super) fn has_negation_mismatch_from_analyzed(
    claim: &AnalyzedText,
    evidence: &AnalyzedText,
) -> bool {
    super::has_negation_mismatch_clauses(&claim.clauses, &evidence.clauses)
}

pub(super) fn has_clause_antonym_or_role_inversion_from_analyzed(
    claim: &AnalyzedText,
    source: &AnalyzedText,
) -> bool {
    super::has_clause_antonym_or_role_inversion(&claim.clauses, &source.clauses)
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
    let claim_clauses = super::extract_clauses(claim);
    let evidence_clauses = super::extract_clauses(evidence);
    super::has_negation_mismatch_clauses(&claim_clauses, &evidence_clauses)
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
