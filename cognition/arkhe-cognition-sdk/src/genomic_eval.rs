//! Interface mínima pública de avaliação genômica determinística (`genomic_eval`)
//! conforme `docs/specs/genomic-eval-v0.1.0.md`.
//!
//! Fronteira selada:
//! - não detém chaves criptográficas (`GENOMIC_EVAL_HOLDS_KEYS = false`);
//! - não grava evidências (`GENOMIC_EVAL_WRITES_EVIDENCE = false`);
//! - não libera efeitos (`GENOMIC_EVAL_RELEASES_EFFECT = false`);
//! - não utiliza ponto flutuante bruto em vereditos ou recibos.

use arkhe_core::review::ReviewDecision;
use arkhe_core::Digest32;
use serde::{Deserialize, Serialize};

/// Constantes explícitas da fronteira selada do módulo `genomic_eval`.
pub const GENOMIC_EVAL_HOLDS_KEYS: bool = false;
pub const GENOMIC_EVAL_WRITES_EVIDENCE: bool = false;
pub const GENOMIC_EVAL_RELEASES_EFFECT: bool = false;

/// Status honesto da especificação e dos benchmarks externos.
pub const GENOMIC_EVAL_SPEC_STATUS: &str = "NOT_FROZEN";
pub const GENOMIC_EVAL_BENCHMARK_STATUS: &str = "RATTLE / AnTT NOT_RUN";

/// Domínio criptográfico BLAKE3 para o digest canônico de candidatos genômicos.
pub const GENOMIC_CANDIDATE_DOMAIN: &[u8] = b"AKG:GENOMIC:CANDIDATE:v1\0";

/// Voto estruturado de um adjudicador independente sobre um candidato genômico.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdjudicatorVote {
    /// Identificador da família do adjudicador (normalizado para anti-*echo chamber*).
    pub adjudicator_family: String,
    /// `true` se o adjudicador aprova o candidato; `false` se rejeita.
    pub approves: bool,
    /// Confiança declarada em *basis points* (`0..=10_000`), sem ponto flutuante.
    pub confidence_bps: Option<u16>,
}

/// Entrada mínima para avaliação determinística de um candidato genômico.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenomicEvalRequest {
    /// Identificador estável do candidato avaliado.
    pub candidate_id: String,
    /// Sequência genômica candidata (ASCII).
    pub sequence: Vec<u8>,
    /// Sequência de referência usada na sobreposição de `k`-mers (ASCII).
    pub reference_sequence: Vec<u8>,
    /// Tamanho `k` para sobreposição de `k`-mers (`kmer_overlap_bps`).
    pub kmer_size: usize,
    /// Tamanho de unidade `k` para detecção de repetições em tandem (`count_tandem_repeats`).
    pub tandem_unit_k: usize,
    /// Votos de adjudicadores independentes sujeitos à regra `GEN-I2`.
    pub adjudicator_votes: Vec<AdjudicatorVote>,
}

/// Política determinística e *fail-closed* para avaliação genômica.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenomicEvalPolicy {
    /// Digest da política de revisão ecoado no `ReviewDecision`.
    pub review_policy_digest: Digest32,
    /// Somente configuração aprovada pelo host habilita `Approve`/`AutoAccept` (padrão `false`).
    pub automation_approved: bool,
    /// Comprimento mínimo exigido da sequência candidata.
    pub min_sequence_len: usize,
    /// Número máximo permitido de repetições em tandem.
    pub max_tandem_repeats: usize,
    /// Piso mínimo de sobreposição de `k`-mers via Jaccard em *basis points* (`0..=10_000`).
    pub min_kmer_overlap_bps: u32,
    /// Limite inferior permitido para CpG O/E em *basis points* (`10_000` = `1.0000`).
    pub min_cpg_oe_bps: u32,
    /// Limite superior permitido para CpG O/E em *basis points* (`10_000` = `1.0000`).
    pub max_cpg_oe_bps: u32,
    /// Confiança mínima exigida de cada adjudicador em *basis points* (`0..=10_000`).
    pub min_confidence_bps: u16,
    /// Número mínimo de famílias distintas de adjudicadores (anti-*echo chamber*).
    pub min_distinct_adjudicators: usize,
}

impl Default for GenomicEvalPolicy {
    fn default() -> Self {
        Self {
            review_policy_digest: Digest32::ZERO,
            automation_approved: false,
            min_sequence_len: 8,
            max_tandem_repeats: 2,
            min_kmer_overlap_bps: 5_000,
            min_cpg_oe_bps: 5_000,
            max_cpg_oe_bps: 20_000,
            min_confidence_bps: 8_000,
            min_distinct_adjudicators: 2,
        }
    }
}

/// Métricas determinísticas inteiras e projeções decimais ASCII (zero floats brutos).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenomicMetrics {
    /// Comprimento da sequência candidata em bases.
    pub sequence_len: usize,
    /// Total de repetições em tandem de unidade `tandem_unit_k` em todos os offsets de fase `0..k`.
    pub tandem_repeats: usize,
    /// Similaridade Jaccard de `k`-mers em *basis points* (`0..=10_000`), ou `None` se indefinida.
    pub kmer_overlap_bps: Option<u32>,
    /// Projeção decimal ASCII exata de `kmer_overlap_bps` (ex.: `"0.8750"`).
    pub kmer_overlap_decimal: Option<String>,
    /// Razão CpG observado/esperado em *basis points* (`10_000` = `1.0000`), ou `None` se indefinida.
    pub cpg_oe_bps: Option<u32>,
    /// Projeção decimal ASCII exata de `cpg_oe_bps` (ex.: `"1.0000"`).
    pub cpg_oe_decimal: Option<String>,
}

/// Veredito determinístico da avaliação genômica (compatível com `GEN-I2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GenomicEvalVerdict {
    /// Métricas válidas, unanimidade de adjudicadores distintos e automação aprovada.
    Approve,
    /// Violação dura de métrica determinística ou rejeição unânime dos adjudicadores.
    Reject,
    /// `GEN-I2` *fail-closed*: empate, divergência, quórum insuficiente, métrica indisponível ou automação desabilitada.
    RequireThirdAdjudicator,
}

/// Motivos fechados e determinísticos associados a um [`GenomicEvalReport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GenomicEvalReason {
    SequenceTooShort,
    InvalidPolicy,
    TandemRepeatsExceeded,
    KmerOverlapUnavailable,
    KmerOverlapBelowFloor,
    CpgOeUnavailable,
    CpgOeOutOfBounds,
    InsufficientAdjudicators,
    AdjudicatorTieOrDivergence,
    LowOrUnknownConfidence,
    AutomationNotApproved,
    AdjudicatorsRejected,
}

/// Relatório determinístico da avaliação genômica (sem ponto flutuante bruto).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenomicEvalReport {
    pub receipt_schema_version: String,
    pub spec_status: String,
    pub benchmark_status: String,
    pub candidate_id: String,
    pub candidate_digest: Digest32,
    pub metrics: GenomicMetrics,
    pub verdict: GenomicEvalVerdict,
    pub reasons: Vec<GenomicEvalReason>,
    pub review_policy_digest: Digest32,
}

impl GenomicEvalReport {
    /// Converte o veredito genômico em [`ReviewDecision`] *fail-closed* para
    /// consumo por `ContainmentGate::authorize_routed_admitted`.
    pub fn to_review_decision(&self) -> ReviewDecision {
        todo!("implementado no commit seguinte")
    }
}

/// Conta repetições em tandem de unidade `k` em tempo `O(n)` cobrindo todos os offsets de fase `0..k`.
pub fn count_tandem_repeats(_seq: &[u8], _k: usize) -> usize {
    todo!("implementado no commit seguinte")
}

/// Calcula a sobreposição de `k`-mers (índice de Jaccard) em *basis points* (`0..=10_000`).
///
/// Retorna `None` quando `k == 0` ou qualquer sequência possui comprimento menor que `k`.
pub fn kmer_overlap_bps(_seq_a: &[u8], _seq_b: &[u8], _k: usize) -> Option<u32> {
    todo!("implementado no commit seguinte")
}

/// Calcula a razão CpG O/E em *basis points* (`10_000` = `1.0000`) sem *panic*.
///
/// Retorna `None` quando `seq.len() < 2`, contagem de `'C'` == `0` ou contagem de `'G'` == `0`.
pub fn cpg_oe_bps(_seq: &[u8]) -> Option<u32> {
    todo!("implementado no commit seguinte")
}

/// Formata um inteiro em *basis points* como string decimal ASCII exata com 4 casas decimais.
pub fn format_bps_decimal(_bps: u32) -> String {
    todo!("implementado no commit seguinte")
}

/// Avalia um candidato genômico de forma pura, síncrona, determinística e *fail-closed*.
pub fn evaluate_genomic_candidate(
    _request: &GenomicEvalRequest,
    _policy: &GenomicEvalPolicy,
) -> GenomicEvalReport {
    todo!("implementado no commit seguinte")
}
