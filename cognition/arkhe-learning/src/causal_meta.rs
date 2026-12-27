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
    fn compute_digests(
        evidence_id: &str,
        expert_id: &str,
        task_id: &str,
        causal_claim: &str,
        causal_graph_digest: Digest32,
        causal_parents: &[Digest32],
    ) -> Result<(Digest32, Digest32), MetaLearningGateError> {
        let payload_bytes = serde_json::to_vec(&(
            evidence_id,
            expert_id,
            task_id,
            causal_claim,
            causal_graph_digest,
        ))
        .map_err(|_| {
            MetaLearningGateError::InvalidExpertEvidence(
                "falha na serialização canônica do EvidenceItem".into(),
            )
        })?;
        let payload_digest =
            Digest32::blake3(EXPERT_CAUSAL_EVIDENCE_PAYLOAD_DOMAIN, &payload_bytes);

        let record_bytes = serde_json::to_vec(&(
            EXPERT_CAUSAL_JUDGMENT_KIND,
            evidence_id,
            payload_digest,
            causal_parents,
        ))
        .map_err(|_| {
            MetaLearningGateError::InvalidExpertEvidence(
                "falha na serialização do record_hash do EvidenceItem".into(),
            )
        })?;
        let record_hash = Digest32::blake3(EXPERT_CAUSAL_EVIDENCE_RECORD_DOMAIN, &record_bytes);
        Ok((payload_digest, record_hash))
    }

    /// Registra um julgamento causal de especialista como [`EvidenceItem`] auditável (`META-G2`).
    pub fn record_expert_causal_judgment(
        evidence_id: impl Into<String>,
        expert_id: impl Into<String>,
        task_id: impl Into<String>,
        causal_claim: impl Into<String>,
        causal_graph_digest: Digest32,
        causal_parents: Vec<Digest32>,
    ) -> Result<Self, MetaLearningGateError> {
        let evidence_id = evidence_id.into();
        let expert_id = expert_id.into();
        let task_id = task_id.into();
        let causal_claim = causal_claim.into();

        if evidence_id.trim().is_empty() {
            return Err(MetaLearningGateError::InvalidExpertEvidence(
                "evidence_id não pode ser vazio".into(),
            ));
        }
        if expert_id.trim().is_empty() {
            return Err(MetaLearningGateError::InvalidExpertEvidence(
                "expert_id não pode ser vazio".into(),
            ));
        }
        if task_id.trim().is_empty() {
            return Err(MetaLearningGateError::InvalidExpertEvidence(
                "task_id não pode ser vazio".into(),
            ));
        }
        if causal_claim.trim().is_empty() {
            return Err(MetaLearningGateError::InvalidExpertEvidence(
                "causal_claim não pode ser vazio".into(),
            ));
        }
        if causal_graph_digest == Digest32::ZERO {
            return Err(MetaLearningGateError::InvalidExpertEvidence(
                "causal_graph_digest não pode ser zero".into(),
            ));
        }

        let (payload_digest, record_hash) = Self::compute_digests(
            &evidence_id,
            &expert_id,
            &task_id,
            &causal_claim,
            causal_graph_digest,
            &causal_parents,
        )?;

        Ok(Self {
            evidence_id,
            expert_id,
            task_id,
            causal_claim,
            causal_graph_digest,
            causal_parents,
            payload_digest,
            record_hash,
        })
    }

    /// Verifica a integridade estrutural e os digests BLAKE3 do [`EvidenceItem`] em modo fail-closed.
    pub fn verify_integrity(&self) -> Result<(), MetaLearningGateError> {
        if self.evidence_id.trim().is_empty()
            || self.expert_id.trim().is_empty()
            || self.task_id.trim().is_empty()
            || self.causal_claim.trim().is_empty()
            || self.causal_graph_digest == Digest32::ZERO
        {
            return Err(MetaLearningGateError::InvalidExpertEvidence(
                "campos obrigatórios de EvidenceItem ausentes ou zerados".into(),
            ));
        }
        let (expected_payload, expected_record) = Self::compute_digests(
            &self.evidence_id,
            &self.expert_id,
            &self.task_id,
            &self.causal_claim,
            self.causal_graph_digest,
            &self.causal_parents,
        )?;
        if self.payload_digest != expected_payload {
            return Err(MetaLearningGateError::InvalidExpertEvidence(
                "payload_digest do EvidenceItem não confere (possível adulteração)".into(),
            ));
        }
        if self.record_hash != expected_record {
            return Err(MetaLearningGateError::InvalidExpertEvidence(
                "record_hash do EvidenceItem não confere (possível adulteração)".into(),
            ));
        }
        Ok(())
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
    target_task_id: &str,
    baseline_ood_score_bps: u16,
    adapted_ood_score_bps: u16,
    declared_cause: Option<NegativeTransferCause>,
    causal_explanation: Option<String>,
    mut expert_evidence_refs: Vec<Digest32>,
) -> Result<NegativeTransferReport, MetaLearningGateError> {
    if target_task_id.trim().is_empty() {
        return Err(MetaLearningGateError::InvalidConfiguration(
            "target_task_id não pode ser vazio".into(),
        ));
    }
    if baseline_ood_score_bps > 10_000 || adapted_ood_score_bps > 10_000 {
        return Err(MetaLearningGateError::InvalidConfiguration(
            "scores OOD devem estar no intervalo 0..=10_000 bps".into(),
        ));
    }

    let performance_delta_bps =
        i32::from(adapted_ood_score_bps) - i32::from(baseline_ood_score_bps);
    let negative_transfer_detected = performance_delta_bps < 0;
    let normalized_explanation = causal_explanation
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    expert_evidence_refs.sort_by_key(|a| a.0);
    expert_evidence_refs.dedup();

    let payload = serde_json::to_vec(&(
        target_task_id,
        baseline_ood_score_bps,
        adapted_ood_score_bps,
        performance_delta_bps,
        negative_transfer_detected,
        declared_cause,
        &normalized_explanation,
        &expert_evidence_refs,
    ))
    .map_err(|_| {
        MetaLearningGateError::InvalidConfiguration(
            "falha ao serializar NegativeTransferReport".into(),
        )
    })?;
    let report_digest = Digest32::blake3(NEGATIVE_TRANSFER_REPORT_DOMAIN, &payload);

    Ok(NegativeTransferReport {
        target_task_id: target_task_id.to_owned(),
        baseline_ood_score_bps,
        adapted_ood_score_bps,
        performance_delta_bps,
        negative_transfer_detected,
        declared_cause,
        causal_explanation: normalized_explanation,
        expert_evidence_refs,
        report_digest,
    })
}

/// Avalia em modo fail-closed os portões `META-G1..G3` sobre uma tentativa de adaptação OOD.
///
/// Invariante estrutural preservada em passagem única via [`DistributionDistance::compute`]:
/// `max_causal_similarity_bps == 10_000 - distribution_distance.min_causal_distance_bps`,
/// eliminando revalidação de integridade e varredura duplicada sobre `training_distribution`.
pub fn evaluate_meta_learning_ood_gates(
    request: &OodAdaptationRequest,
    config: &MetaLearningGateConfig,
) -> Result<(MetaLearningGateOutcome, WorkerExecutionRecord), MetaLearningGateError> {
    if config.min_causal_similarity_bps > 10_000
        || config.ood_distance_threshold_bps > 10_000
        || config.max_distribution_distance_bps > 10_000
    {
        return Err(MetaLearningGateError::InvalidConfiguration(
            "limiares de MetaLearningGateConfig devem estar em 0..=10_000 bps".into(),
        ));
    }

    // META-G1 / META-G3: validar integridade da distribuição de treino e do embedding alvo.
    request
        .training_distribution
        .verify_integrity()
        .map_err(|e| MetaLearningGateError::InvalidCausalEmbedding(e.to_string()))?;
    request
        .target_embedding
        .verify_integrity()
        .map_err(|e| MetaLearningGateError::InvalidCausalEmbedding(e.to_string()))?;

    let mut max_causal_similarity_bps = 0u16;
    for train_emb in &request.training_distribution.causal_embeddings {
        let sim = train_emb.causal_similarity_bps(&request.target_embedding);
        if sim > max_causal_similarity_bps {
            max_causal_similarity_bps = sim;
        }
    }

    // META-G3: calcular distância distribucional declarada entre treino e alvo.
    let distribution_distance = DistributionDistance::compute(
        &request.training_distribution,
        &request.target_embedding,
        config.ood_distance_threshold_bps,
    )
    .map_err(|e| MetaLearningGateError::InvalidCausalEmbedding(e.to_string()))?;

    // META-G2: validar julgamentos causais de especialistas registrados como EvidenceItem.
    let mut verified_expert_evidence_refs = Vec::with_capacity(request.expert_judgments.len());
    for item in &request.expert_judgments {
        item.verify_integrity()?;
        if item.task_id != request.target_embedding.task_id {
            return Err(MetaLearningGateError::InvalidExpertEvidence(format!(
                "EvidenceItem '{}' refere-se à tarefa '{}', esperada '{}'",
                item.evidence_id, item.task_id, request.target_embedding.task_id
            )));
        }
        if item.causal_graph_digest != request.target_embedding.causal_graph_digest {
            return Err(MetaLearningGateError::InvalidExpertEvidence(format!(
                "EvidenceItem '{}' possui causal_graph_digest divergente do target_embedding (esperado {}, obtido {})",
                item.evidence_id,
                request.target_embedding.causal_graph_digest.to_hex(),
                item.causal_graph_digest.to_hex()
            )));
        }
        verified_expert_evidence_refs.push(item.record_hash);
    }
    verified_expert_evidence_refs.sort_by_key(|a| a.0);
    verified_expert_evidence_refs.dedup();

    if distribution_distance.is_ood
        && config.require_expert_evidence_for_ood
        && verified_expert_evidence_refs.is_empty()
    {
        return Err(MetaLearningGateError::InvalidExpertEvidence(
            "adaptação OOD exige ao menos um julgamento causal de especialista registrado como EvidenceItem".into(),
        ));
    }

    // META-G2: detectar transferência negativa OOD e exigir causa declarada (fail-closed).
    let negative_transfer_report = detect_negative_transfer(
        &request.target_embedding.task_id,
        request.baseline_ood_score_bps,
        request.adapted_ood_score_bps,
        request.declared_negative_transfer_cause,
        request.causal_explanation.clone(),
        verified_expert_evidence_refs.clone(),
    )?;

    if negative_transfer_report.negative_transfer_detected {
        if negative_transfer_report.declared_cause.is_none()
            || negative_transfer_report.causal_explanation.is_none()
        {
            return Err(MetaLearningGateError::UnreportedNegativeTransfer {
                target_task_id: negative_transfer_report.target_task_id.clone(),
                performance_delta_bps: negative_transfer_report.performance_delta_bps,
                report: Box::new(negative_transfer_report),
            });
        }
        return Err(MetaLearningGateError::NegativeTransferBlocked {
            report: Box::new(negative_transfer_report),
        });
    }

    // META-G3 / META-G1: bloquear deslocamento distribucional ou divergência causal acima do limite.
    if distribution_distance.min_causal_distance_bps > config.max_distribution_distance_bps
        || max_causal_similarity_bps < config.min_causal_similarity_bps
    {
        return Err(MetaLearningGateError::DistributionShiftBlocked {
            distance: Box::new(distribution_distance),
            max_allowed_bps: config.max_distribution_distance_bps,
        });
    }

    let outcome_payload = serde_json::to_vec(&(
        &request.target_embedding.embedding_digest,
        max_causal_similarity_bps,
        &negative_transfer_report.report_digest,
        &distribution_distance,
        &verified_expert_evidence_refs,
    ))
    .map_err(|_| {
        MetaLearningGateError::InvalidConfiguration(
            "falha ao serializar veredito META-G1..G3".into(),
        )
    })?;
    let output_digest = Digest32::blake3(META_LEARNING_GATE_OUTCOME_DOMAIN, &outcome_payload);

    let wer = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-learning".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest: request.target_embedding.embedding_digest,
        output_digest,
        evidence_refs: verified_expert_evidence_refs.clone(),
        confidence_bps: None,
        uncertainty_note: Some(
            "META-G1..G3 causal OOD gate approved; proposal only without write authority".into(),
        ),
        execution_id: format!("learn:meta-ood:{}", output_digest.to_hex()),
        formal_invariant_proof: None,
    };
    let worker_record_digest = wer.digest();

    let outcome = MetaLearningGateOutcome {
        admitted: true,
        max_causal_similarity_bps,
        negative_transfer_report,
        distribution_distance,
        verified_expert_evidence_refs,
        worker_record_digest,
        rejection_reason: None,
    };

    Ok((outcome, wer))
}
