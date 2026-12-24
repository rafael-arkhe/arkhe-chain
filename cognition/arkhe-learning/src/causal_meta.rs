//! Portões de meta-learning causal (`META-G1..G3`) para prevenção de transferência
//! negativa silenciosa em adaptação fora da distribuição (OOD).
//!
//! # Contratos
//! - `META-G1`: similaridade causal entre tarefas via [`CausalTaskEmbedding`].
//! - `META-G2`: detecção explícita de `negative transfer` em adaptação OOD
//!   ([`NegativeTransferReport`] com causa declarada) e registro de julgamentos
//!   causais de especialistas como [`EvidenceItem`].
//! - `META-G3`: declaração da distribuição de treino ([`TrainingTaskDistribution`])
//!   e distância distribucional para o alvo ([`DistributionDistance`]).

use arkhe_cognition_sdk::{worker::WorkerExecutionRecord, Digest32, EvidenceEnvelope};
pub use arkhe_world_model::{
    CausalMechanismSignature, CausalTaskEmbedding, DistributionDistance, TrainingTaskDistribution,
};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Tipo canônico de evidência para julgamento causal de especialista (`META-G2`).
pub const EXPERT_CAUSAL_JUDGMENT_KIND: &str = "arkhe/expert-causal-judgment/v1";

/// Domínio criptográfico BLAKE3 para o payload canônico de [`EvidenceItem`] (`META-G2`).
pub const EXPERT_CAUSAL_EVIDENCE_PAYLOAD_DOMAIN: &[u8] =
    b"AKG:LEARNING:EXPERT-CAUSAL-EVIDENCE:PAYLOAD:v1\0";

/// Domínio criptográfico BLAKE3 para o `record_hash` canônico de [`EvidenceItem`] (`META-G2`).
pub const EXPERT_CAUSAL_EVIDENCE_RECORD_DOMAIN: &[u8] =
    b"AKG:LEARNING:EXPERT-CAUSAL-EVIDENCE:RECORD:v1\0";

/// Domínio criptográfico BLAKE3 para o digest canônico de [`NegativeTransferReport`] (`META-G2`).
pub const NEGATIVE_TRANSFER_REPORT_DOMAIN: &[u8] = b"AKG:LEARNING:NEGATIVE-TRANSFER-REPORT:v1\0";

/// Domínio criptográfico BLAKE3 para o digest de saída do portão `META-G1..G3`.
pub const META_LEARNING_GATE_OUTCOME_DOMAIN: &[u8] = b"AKG:LEARNING:META-OOD-GATE:v1\0";

/// Registro auditável de julgamento causal de especialista como item de evidência (`META-G2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceItem {
    pub evidence_id: String,
    pub expert_id: String,
    pub task_id: String,
    pub causal_claim: String,
    /// Digest do grafo causal ou embedding ao qual o julgamento de especialista se refere.
    pub causal_graph_digest: Digest32,
    /// Referências causais antecedentes na cadeia de evidência.
    pub causal_parents: Vec<Digest32>,
    /// Digest BLAKE3 canônico do payload do julgamento causal.
    pub payload_digest: Digest32,
    /// Digest BLAKE3 canônico do registro de evidência.
    pub record_hash: Digest32,
}

impl EvidenceItem {
    /// Registra um julgamento causal de especialista como [`EvidenceItem`] auditável (`META-G2`).
    pub fn record_expert_causal_judgment(
        _evidence_id: impl Into<String>,
        _expert_id: impl Into<String>,
        _task_id: impl Into<String>,
        _causal_claim: impl Into<String>,
        _causal_graph_digest: Digest32,
        _causal_parents: Vec<Digest32>,
    ) -> Result<Self, MetaLearningGateError> {
        Err(MetaLearningGateError::InvalidConfiguration(
            "META-G2 EvidenceItem::record_expert_causal_judgment ainda não implementado".into(),
        ))
    }

    /// Verifica a integridade estrutural e os digests BLAKE3 do [`EvidenceItem`] em modo fail-closed.
    pub fn verify_integrity(&self) -> Result<(), MetaLearningGateError> {
        Err(MetaLearningGateError::InvalidConfiguration(
            "META-G2 EvidenceItem::verify_integrity ainda não implementado".into(),
        ))
    }

    /// Converte o [`EvidenceItem`] em [`EvidenceEnvelope`] compatível com `EvidenceReader`.
    #[must_use]
    pub fn to_evidence_envelope(&self, subject: Digest32) -> EvidenceEnvelope {
        EvidenceEnvelope {
            record_hash: self.record_hash,
            kind: EXPERT_CAUSAL_JUDGMENT_KIND.to_owned(),
            subject,
            payload_digest: self.payload_digest,
            policy_digest: None,
            causal_parents: self.causal_parents.clone(),
        }
    }
}

/// Causa causal declarada para transferência negativa em adaptação OOD (`META-G2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NegativeTransferCause {
    /// Inversão ou incompatibilidade de mecanismos causais entre treino e alvo.
    CausalMechanismMismatch,
    /// Mudança de confundidor ou variável latente não representada no suporte de treino.
    ConfounderShift,
    /// Similaridade espúria de features mascarando divergência estrutural causal.
    SpuriousFeatureCorrelation,
    /// Distância distribucional acima do limite seguro de extrapolação.
    DistributionShiftExceeded,
}

impl fmt::Display for NegativeTransferCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CausalMechanismMismatch => write!(f, "causal_mechanism_mismatch"),
            Self::ConfounderShift => write!(f, "confounder_shift"),
            Self::SpuriousFeatureCorrelation => write!(f, "spurious_feature_correlation"),
            Self::DistributionShiftExceeded => write!(f, "distribution_shift_exceeded"),
        }
    }
}

/// Relatório determinístico de detecção de `negative transfer` em adaptação OOD (`META-G2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NegativeTransferReport {
    pub target_task_id: String,
    /// Desempenho baseline na tarefa alvo sem meta-transferência (`0..=10_000` bps).
    pub baseline_ood_score_bps: u16,
    /// Desempenho observado após meta-adaptação (`0..=10_000` bps).
    pub adapted_ood_score_bps: u16,
    /// Variação de desempenho (`adapted - baseline`; valores negativos indicam degradação).
    pub performance_delta_bps: i32,
    /// `true` quando há transferência negativa (`performance_delta_bps < 0`).
    pub negative_transfer_detected: bool,
    /// Causa causal declarada quando `negative_transfer_detected == true`.
    pub declared_cause: Option<NegativeTransferCause>,
    /// Explicação causal estruturada exigida quando há transferência negativa.
    pub causal_explanation: Option<String>,
    /// Referências criptográficas aos julgamentos causais de especialistas (`EvidenceItem`).
    pub expert_evidence_refs: Vec<Digest32>,
    /// Digest BLAKE3 canônico do relatório.
    pub report_digest: Digest32,
}

/// Política determinística dos portões de meta-learning causal `META-G1..G3`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetaLearningGateConfig {
    /// Similaridade causal mínima exigida para admitir transferência (`0..=10_000` bps).
    pub min_causal_similarity_bps: u16,
    /// Limiar de distância causal acima do qual a tarefa é classificada como OOD (`0..=10_000` bps).
    pub ood_distance_threshold_bps: u16,
    /// Distância distribucional máxima permitida para admissão (`0..=10_000` bps).
    pub max_distribution_distance_bps: u16,
    /// Exige ao menos um julgamento causal de especialista (`EvidenceItem`) em adaptação OOD.
    pub require_expert_evidence_for_ood: bool,
}

impl Default for MetaLearningGateConfig {
    fn default() -> Self {
        Self {
            min_causal_similarity_bps: 7_000,
            ood_distance_threshold_bps: 2_500,
            max_distribution_distance_bps: 3_000,
            require_expert_evidence_for_ood: true,
        }
    }
}

/// Requisição de adaptação OOD submetida aos portões `META-G1..G3`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OodAdaptationRequest {
    pub training_distribution: TrainingTaskDistribution,
    pub target_embedding: CausalTaskEmbedding,
    /// Desempenho baseline na tarefa alvo sem meta-transferência (`0..=10_000` bps).
    pub baseline_ood_score_bps: u16,
    /// Desempenho observado após meta-adaptação (`0..=10_000` bps).
    pub adapted_ood_score_bps: u16,
    /// Causa causal declarada (obrigatória sob degradação para evitar silêncio causal).
    pub declared_negative_transfer_cause: Option<NegativeTransferCause>,
    /// Explicação causal textual (obrigatória sob degradação).
    pub causal_explanation: Option<String>,
    /// Julgamentos causais de especialistas registrados como [`EvidenceItem`].
    pub expert_judgments: Vec<EvidenceItem>,
}

/// Veredito determinístico emitido pelos portões `META-G1..G3`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetaLearningGateOutcome {
    /// `true` somente quando todos os portões `META-G1..G3` aprovam sem transferência negativa.
    pub admitted: bool,
    /// Maior similaridade causal entre a tarefa alvo e a distribuição de treino (`META-G1`).
    pub max_causal_similarity_bps: u16,
    /// Relatório explícito de detecção de transferência negativa (`META-G2`).
    pub negative_transfer_report: NegativeTransferReport,
    /// Distância distribucional declarada entre treino e alvo (`META-G3`).
    pub distribution_distance: DistributionDistance,
    /// Referências criptográficas aos [`EvidenceItem`] de especialistas validados (`META-G2`).
    pub verified_expert_evidence_refs: Vec<Digest32>,
    /// Digest do `WorkerExecutionRecord` correspondente (proposta apenas, ADR-001).
    pub worker_record_digest: Digest32,
    /// Motivo estruturado caso `admitted == false`.
    pub rejection_reason: Option<String>,
}

/// Erros fail-closed dos portões `META-G1..G3`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetaLearningGateError {
    /// `META-G1`: embedding causal ausente, vazio ou com integridade inválida.
    InvalidCausalEmbedding(String),
    /// `META-G2`: degradação OOD ocorreu sem declaração explícita de causa ou explicação causal.
    UnreportedNegativeTransfer {
        target_task_id: String,
        performance_delta_bps: i32,
        report: Box<NegativeTransferReport>,
    },
    /// `META-G2`: transferência negativa OOD detectada e bloqueada com relatório causal explícito.
    NegativeTransferBlocked { report: Box<NegativeTransferReport> },
    /// `META-G2`: julgamento causal de especialista (`EvidenceItem`) ausente ou adulterado.
    InvalidExpertEvidence(String),
    /// `META-G3`: distância distribucional ou divergência causal excedeu o limite permitido.
    DistributionShiftBlocked {
        distance: Box<DistributionDistance>,
        max_allowed_bps: u16,
    },
    /// Parâmetros de configuração ou entradas inválidas.
    InvalidConfiguration(String),
}

impl fmt::Display for MetaLearningGateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCausalEmbedding(msg) => {
                write!(f, "META-G1 rejeitado: embedding causal inválido ({msg})")
            }
            Self::UnreportedNegativeTransfer {
                target_task_id,
                performance_delta_bps,
                ..
            } => write!(
                f,
                "META-G2 bloqueado (fail-closed): transferência negativa não reportada na tarefa OOD '{target_task_id}' (delta={performance_delta_bps} bps)"
            ),
            Self::NegativeTransferBlocked { report } => write!(
                f,
                "META-G2 bloqueado: transferência negativa detectada em '{}' (delta={} bps, causa={:?})",
                report.target_task_id, report.performance_delta_bps, report.declared_cause
            ),
            Self::InvalidExpertEvidence(msg) => {
                write!(
                    f,
                    "META-G2 rejeitado: evidência de especialista inválida ou ausente ({msg})"
                )
            }
            Self::DistributionShiftBlocked {
                distance,
                max_allowed_bps,
            } => write!(
                f,
                "META-G3 bloqueado: distância distribucional causal ({} bps) excedeu o limite ({max_allowed_bps} bps) para tarefa '{}'",
                distance.min_causal_distance_bps, distance.target_task_id
            ),
            Self::InvalidConfiguration(msg) => {
                write!(f, "configuração inválida dos portões META-G1..G3: {msg}")
            }
        }
    }
}

impl std::error::Error for MetaLearningGateError {}

/// Constrói o [`NegativeTransferReport`] determinístico para uma tentativa de adaptação OOD (`META-G2`).
pub fn detect_negative_transfer(
    _target_task_id: &str,
    _baseline_ood_score_bps: u16,
    _adapted_ood_score_bps: u16,
    _declared_cause: Option<NegativeTransferCause>,
    _causal_explanation: Option<String>,
    _expert_evidence_refs: Vec<Digest32>,
) -> Result<NegativeTransferReport, MetaLearningGateError> {
    Err(MetaLearningGateError::InvalidConfiguration(
        "META-G2 detect_negative_transfer ainda não implementado".into(),
    ))
}

/// Avalia em modo fail-closed os portões `META-G1..G3` sobre uma tentativa de adaptação OOD.
pub fn evaluate_meta_learning_ood_gates(
    _request: &OodAdaptationRequest,
    _config: &MetaLearningGateConfig,
) -> Result<(MetaLearningGateOutcome, WorkerExecutionRecord), MetaLearningGateError> {
    Err(MetaLearningGateError::InvalidConfiguration(
        "portões META-G1..G3 ainda não implementados".into(),
    ))
}
