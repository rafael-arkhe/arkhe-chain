//! Contratos e traits de orquestração cognitiva determinística do `arkhe-runtime`.
//!
//! Define a interface de integração (`CognitiveOrchestrationEngine`) e o contrato
//! de persistência/hidratação de evidências (`CognitiveEvidenceStore`) antes da
//! implementação concreta dos serviços e handlers HTTP, preservando o limite
//! estrito da ADR-001: motores cognitivos produzem apenas propostas
//! (`WorkerExecutionRecord`) e toda saída protegida exige admissão explícita
//! pelo `ContainmentGate`.

use arkhe_cognition_sdk::{Digest32, EvidenceEnvelope};
use arkhe_core::{work::WorkIntent, worker::WorkerExecutionRecord};
use arkhe_governance::PolicyBinding;
use arkhe_learning::dream_rsi::{
    ShadowComparisonConfig, ShadowTraceEntry, SignedShadowReportAttestation,
};
use arkhe_metacognition::self_model::HistoryStatus;
use arkhe_world_model::{CapabilityTier, CausalScenario};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Decisão serializável de contenção aplicada pelo `ContainmentGate` sobre saídas protegidas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum ContainmentDecisionSummary {
    Allow { authorization_ref: Digest32 },
    Reject { reason: String },
}

/// Erro tipado e fail-closed da camada de orquestração cognitiva.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CognitiveOrchestrationError {
    #[error("entrada cognitiva inválida: {0}")]
    InvalidInput(String),
    #[error("isolamento de tenant violado: {0}")]
    TenantViolation(String),
    #[error("saída protegida rejeitada pelo ContainmentGate: {0}")]
    ContainmentRejected(String),
    #[error("falha no motor cognitivo determinístico: {0}")]
    EngineRejected(String),
    #[error("evidência ausente ou inconsistente no armazenamento: {0}")]
    EvidenceNotFound(String),
    #[error("erro de armazenamento de evidências: {0}")]
    Storage(String),
}

/// Instantâneo imutável de evidências hidratadas a partir do armazenamento do runtime
/// (como `PgWormGraph` ou `WormGraph`) para leitura pura pelos motores cognitivos.
#[derive(Debug, Clone, Default)]
pub struct HydratedEvidenceSnapshot {
    pub envelopes: BTreeMap<Digest32, EvidenceEnvelope>,
    pub payloads: BTreeMap<Digest32, Vec<u8>>,
}

/// Contrato assíncrono de armazenamento para hidratar instantâneos imutáveis de
/// evidências e persistir `WorkerExecutionRecord`s produzidos pelos motores.
#[async_trait::async_trait]
pub trait CognitiveEvidenceStore: Send + Sync {
    /// Hidrata um instantâneo imutável contendo os envelopes referenciados.
    async fn hydrate_snapshot(
        &self,
        evidence_refs: &[Digest32],
    ) -> Result<HydratedEvidenceSnapshot, CognitiveOrchestrationError>;

    /// Persiste um `WorkerExecutionRecord` no grafo de evidências e retorna o hash do envelope.
    async fn persist_worker_record(
        &self,
        record: &WorkerExecutionRecord,
        kind: &str,
        subject: Digest32,
        policy_digest: Option<Digest32>,
    ) -> Result<Digest32, CognitiveOrchestrationError>;
}

/// Requisição tipada para simulação causal determinística (`arkhe-world-model`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CausalSimulationRequest {
    pub scenario: CausalScenario,
    #[serde(default)]
    pub cohort_id: Option<String>,
    #[serde(default)]
    pub evidence_refs: Vec<Digest32>,
    #[serde(default)]
    pub protected_intent: Option<WorkIntent>,
    #[serde(default)]
    pub policy: Option<PolicyBinding>,
}

/// Resposta tipada da simulação causal com calibração empírica explícita.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CausalSimulationResponse {
    pub target_variable: String,
    pub predicted_value_bps: i64,
    pub node_values_bps: BTreeMap<String, i64>,
    pub topological_order: Vec<String>,
    pub uncertainty_bps: Option<u16>,
    pub confidence_bps: Option<u16>,
    pub calibration_status: HistoryStatus,
    pub capability_tier: CapabilityTier,
    pub scenario_digest: Digest32,
    pub forecast_digest: Digest32,
    pub worker_record: WorkerExecutionRecord,
    pub persisted_record_hash: Digest32,
    pub containment_decision: Option<ContainmentDecisionSummary>,
}

/// Passo resumido de um plano determinístico produzido pelo `arkhe-agent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanStepSummary {
    pub action: String,
    pub protected: bool,
}

/// Requisição tipada para planejamento restrito (`TopologicalDagPlanner` ou `verified_plan`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConstrainedPlanRequest {
    pub intent: WorkIntent,
    #[serde(default)]
    pub task: Option<arkhe_agent::PlanningTask>,
    #[serde(default)]
    pub candidate_plan_json: Option<String>,
    #[serde(default)]
    pub candidate_evidence_ref: Option<Digest32>,
    #[serde(default)]
    pub evidence_refs: Vec<Digest32>,
    #[serde(default)]
    pub policy: Option<PolicyBinding>,
}

/// Resposta tipada de planejamento determinístico com estado de contenção.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConstrainedPlanResponse {
    pub plan_digest: Digest32,
    pub steps: Vec<PlanStepSummary>,
    pub requires_containment: bool,
    pub worker_record: WorkerExecutionRecord,
    pub persisted_record_hash: Digest32,
    pub containment_decision: Option<ContainmentDecisionSummary>,
}

/// Requisição tipada para avaliação Dream-RSI em modo sombra (`arkhe-learning`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowRsiRequest {
    pub base_model_digest: Digest32,
    pub candidate_model_digest: Digest32,
    pub rollback_plan_ref: Digest32,
    pub shadow_eval_ref: Digest32,
    pub signed_report: Option<SignedShadowReportAttestation>,
    pub trace_attestations: Vec<ShadowTraceEntry>,
    /// Chave pública Ed25519 do avaliador isolado do host (hex de 32 bytes).
    pub evaluator_public_key_hex: String,
    #[serde(default)]
    pub evidence_refs: Vec<Digest32>,
    #[serde(default)]
    pub config: Option<ShadowComparisonConfig>,
    #[serde(default)]
    pub protected_intent: Option<WorkIntent>,
    #[serde(default)]
    pub policy: Option<PolicyBinding>,
}

/// Resposta tipada da avaliação Dream-RSI em modo sombra.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowRsiResponse {
    pub proposal_digest: Digest32,
    pub report_digest: Digest32,
    pub candidate_recommended: bool,
    pub cases_evaluated: u32,
    pub worker_record: WorkerExecutionRecord,
    pub persisted_record_hash: Digest32,
    pub containment_decision: Option<ContainmentDecisionSummary>,
}

/// Documento de entrada indexado deterministicamente por tenant para recuperação lexical.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RagDocumentInput {
    pub id: String,
    pub tenant: String,
    pub text: String,
}

/// Requisição tipada para recuperação e fundamentação determinística (`arkhe-rag`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RagGroundRequest {
    pub tenant: String,
    pub subject: String,
    pub query: String,
    pub answer: String,
    pub documents: Vec<RagDocumentInput>,
    #[serde(default)]
    pub top_k: Option<usize>,
    #[serde(default)]
    pub evidence_refs: Vec<Digest32>,
    #[serde(default)]
    pub protected_intent: Option<WorkIntent>,
    #[serde(default)]
    pub policy: Option<PolicyBinding>,
}

/// Citação verificada e vinculada a um documento autorizado do tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RagCitationSummary {
    pub source_ref: Digest32,
    pub chunk_digest: Digest32,
    pub document_id: String,
}

/// Resposta tipada de recuperação e fundamentação determinística (`arkhe-rag`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RagGroundResponse {
    pub answer_digest: Digest32,
    pub grounded: bool,
    pub tenant: String,
    pub citations: Vec<RagCitationSummary>,
    pub retrieved_doc_ids: Vec<String>,
    pub worker_record: WorkerExecutionRecord,
    pub persisted_record_hash: Digest32,
    pub containment_decision: Option<ContainmentDecisionSummary>,
}

/// Trait de integração dos motores cognitivos determinísticos no `arkhe-runtime`.
///
/// Toda implementação deve hidratar evidências imutáveis, invocar os motores
/// determinísticos sem stubs BLAKE3, persistir os `WorkerExecutionRecord`s e
/// aplicar o `ContainmentGate` antes de liberar qualquer saída protegida.
#[async_trait::async_trait]
pub trait CognitiveOrchestrationEngine: Send + Sync {
    async fn simulate_causal(
        &self,
        request: CausalSimulationRequest,
    ) -> Result<CausalSimulationResponse, CognitiveOrchestrationError>;

    async fn plan_constrained(
        &self,
        request: ConstrainedPlanRequest,
    ) -> Result<ConstrainedPlanResponse, CognitiveOrchestrationError>;

    async fn evaluate_shadow_rsi(
        &self,
        request: ShadowRsiRequest,
    ) -> Result<ShadowRsiResponse, CognitiveOrchestrationError>;

    async fn ground_rag(
        &self,
        request: RagGroundRequest,
    ) -> Result<RagGroundResponse, CognitiveOrchestrationError>;
}
