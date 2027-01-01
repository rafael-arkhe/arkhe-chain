//! Contratos e traits de orquestração cognitiva determinística do `arkhe-runtime`.
//!
//! Define a interface de integração (`CognitiveOrchestrationEngine`) e o contrato
//! de persistência/hidratação de evidências (`CognitiveEvidenceStore`) antes da
//! implementação concreta dos serviços e handlers HTTP, preservando o limite
//! estrito da ADR-001: motores cognitivos produzem apenas propostas
//! (`WorkerExecutionRecord`) e toda saída protegida exige admissão explícita
//! pelo `ContainmentGate`.

use crate::{
    acal_monitor::{AcalMonitor, AcalMonitorSnapshot},
    calibration::{cohort_digest_for_id, CalibrationProjectionService},
    http_auth::{
        authenticate_delegated_bearer, AuthenticatedActor, DelegatedAuthPolicy, HttpAuthPolicy,
        SCOPE_COGNITION_EXECUTE,
    },
    http_error::{resolve_locale, HttpApiError},
    http_routes,
};
use arkhe_agent::{
    verified_plan::plan_verified, PinnedModelProposalInput, Planner, PlanningError, PlanningTask,
    TopologicalDagPlanner,
};
use arkhe_cognition_sdk::{
    Digest32, EvidenceEnvelope, EvidenceReader as SnapshotEvidenceReader, ModelClientConfig,
    ModelFuture, ModelPinError, ModelProposal, ModelProvider, ModelProviderError, ModelRequest,
    PinnedInferencePort, VerifiedModelPinConfig,
};
use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceReader as CoreEvidenceReader},
    work::WorkIntent,
    worker::WorkerExecutionRecord,
};
use arkhe_governance::{PolicyBinding, PolicyResolver};
use arkhe_inference_router::{AttestationProof, RoutedInferenceEnvelope, SemanticInferenceRouter};
use arkhe_kernel::{classify, AuthorizationDecision, Classification, ContainmentGate};
use arkhe_l10n::Locale;
use arkhe_learning::dream_rsi::{evaluate_shadow_traces, ShadowRunInput, ShadowTraceEntry};
use arkhe_metacognition::{
    assess_with_snapshot,
    self_model::{CalibrationReport, HistoryStatus},
    CalibrationSnapshotContext, TauEpistemicStatus,
};
use arkhe_rag::{
    ground_retrieved,
    retrieval::{Bm25Index, Document},
    Citation,
};
use arkhe_world_model::{CapabilityTier, CausalScenario, LinearScmBaselineSimulator};
use axum::{
    extract::{Extension, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::Response,
    routing::post,
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::Path,
    sync::Arc,
};

/// Variável de ambiente que define a allowlist de chaves públicas Ed25519
/// confiáveis para validação de traces em `POST /v1/cognition/shadow-rsi`.
///
/// Formatos aceitos:
/// - Objeto JSON: `{"eval-1": "<64-hex>", "eval-2": "<64-hex>"}`
/// - Pares separados por vírgula: `eval-1=<64-hex>,eval-2=<64-hex>`
pub const SHADOW_RSI_EVALUATOR_PUBKEYS_ENV: &str = "ARKHE_SHADOW_RSI_EVALUATOR_PUBKEYS";

fn decode_ed25519_pubkey_hex(key_id: &str, hex_value: &str) -> Result<[u8; 32], String> {
    if key_id.is_empty() || key_id != key_id.trim() {
        return Err(format!(
            "{SHADOW_RSI_EVALUATOR_PUBKEYS_ENV}: evaluator_key_id deve ser não vazio e sem espaços nas extremidades"
        ));
    }
    let raw = hex::decode(hex_value.trim())
        .map_err(|e| format!("{SHADOW_RSI_EVALUATOR_PUBKEYS_ENV}[{key_id}]: hex inválido ({e})"))?;
    let bytes: [u8; 32] = raw.try_into().map_err(|_| {
        format!("{SHADOW_RSI_EVALUATOR_PUBKEYS_ENV}[{key_id}]: chave pública deve conter exatamente 32 bytes")
    })?;
    ed25519_dalek::VerifyingKey::from_bytes(&bytes).map_err(|e| {
        format!(
            "{SHADOW_RSI_EVALUATOR_PUBKEYS_ENV}[{key_id}]: chave pública Ed25519 inválida ({e})"
        )
    })?;
    Ok(bytes)
}

/// Faz o parsing estrito de `ARKHE_SHADOW_RSI_EVALUATOR_PUBKEYS` em um mapa
/// `evaluator_key_id -> [u8; 32]`.
pub fn parse_shadow_rsi_evaluator_pubkeys(raw: &str) -> Result<HashMap<String, [u8; 32]>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(HashMap::new());
    }
    let mut keys = HashMap::new();
    if trimmed.starts_with('{') {
        let parsed: BTreeMap<String, String> = arkhe_verify_core::from_json_str_strict(trimmed)
            .map_err(|e| {
                format!(
                    "{SHADOW_RSI_EVALUATOR_PUBKEYS_ENV}: JSON inválido para mapa de chaves ({e})"
                )
            })?;
        for (key_id, hex_value) in parsed {
            let pubkey = decode_ed25519_pubkey_hex(&key_id, &hex_value)?;
            keys.insert(key_id, pubkey);
        }
        return Ok(keys);
    }

    for entry in trimmed.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let (key_id, hex_value) = entry.split_once('=').ok_or_else(|| {
            format!(
                "{SHADOW_RSI_EVALUATOR_PUBKEYS_ENV}: entrada inválida '{entry}' (esperado 'key_id=<64-hex>')"
            )
        })?;
        let key_id = key_id.trim();
        let pubkey = decode_ed25519_pubkey_hex(key_id, hex_value)?;
        if keys.insert(key_id.to_string(), pubkey).is_some() {
            return Err(format!(
                "{SHADOW_RSI_EVALUATOR_PUBKEYS_ENV}: evaluator_key_id duplicado '{key_id}'"
            ));
        }
    }
    Ok(keys)
}

/// Carrega a allowlist de chaves de avaliadores shadow-rsi a partir de
/// `ARKHE_SHADOW_RSI_EVALUATOR_PUBKEYS`. Quando ausente, retorna mapa vazio
/// (fail-closed: `/v1/cognition/shadow-rsi` responderá HTTP 503).
pub fn load_shadow_rsi_evaluator_pubkeys_from_env() -> Result<HashMap<String, [u8; 32]>, String> {
    match std::env::var(SHADOW_RSI_EVALUATOR_PUBKEYS_ENV) {
        Ok(raw) => parse_shadow_rsi_evaluator_pubkeys(&raw),
        Err(std::env::VarError::NotPresent) => Ok(HashMap::new()),
        Err(err) => Err(format!(
            "falha ao ler {SHADOW_RSI_EVALUATOR_PUBKEYS_ENV}: {err}"
        )),
    }
}

/// Resumo serializável da observação determinística produzida por `arkhe-perception`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerceptionObservationSummary {
    pub input_digest: Digest32,
    pub representation_digest: Digest32,
    pub rejected: bool,
    pub feature_count: u32,
    pub observation_record_digest: Digest32,
}

/// Resumo serializável da avaliação metacognitiva produzida por `arkhe-metacognition`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetacognitiveAssessmentSummary {
    pub confidence_bps: Option<u16>,
    pub evidence_coverage_bps: Option<u16>,
    pub brier_score_ppm: Option<u32>,
    pub expected_calibration_error_bps: Option<u16>,
    pub calibration_status: HistoryStatus,
    pub sample_count: u32,
    pub uncertainty: String,
    pub assessment_record_digest: Digest32,
    #[serde(default)]
    pub tau_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acal_snapshot: Option<AcalMonitorSnapshot>,
}

/// Autorizador compartilhado para aplicar `ContainmentGate` sem duplicar estado.
pub trait ContainmentAuthorizer: Send + Sync {
    fn authorize_cognition(
        &self,
        intent: &WorkIntent,
        record: &WorkerExecutionRecord,
        policy: &PolicyBinding,
    ) -> AuthorizationDecision;
}

impl<R: PolicyResolver + Send + Sync> ContainmentAuthorizer for ContainmentGate<R> {
    fn authorize_cognition(
        &self,
        intent: &WorkIntent,
        record: &WorkerExecutionRecord,
        policy: &PolicyBinding,
    ) -> AuthorizationDecision {
        self.authorize(intent, Some(record), policy)
    }
}

impl<T: ContainmentAuthorizer + ?Sized> ContainmentAuthorizer for Arc<T> {
    fn authorize_cognition(
        &self,
        intent: &WorkIntent,
        record: &WorkerExecutionRecord,
        policy: &PolicyBinding,
    ) -> AuthorizationDecision {
        self.as_ref().authorize_cognition(intent, record, policy)
    }
}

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
    #[error("allowlist de chaves de avaliador shadow-rsi não configurada no servidor: {0}")]
    EvaluatorAllowlistUnconfigured(String),
    #[error("identificador de avaliador não autorizado na allowlist do servidor: {0}")]
    UntrustedEvaluatorKey(String),
    #[error("saída protegida rejeitada pelo ContainmentGate: {0}")]
    ContainmentRejected(String),
    #[error("pinagem M3 rejeitada em modo fail-closed (INT-04): {0}")]
    ModelPinRejected(String),
    #[error("violação da barreira de não-autoridade do substrato M3 (INT-04): {0}")]
    ModelAuthorityViolation(String),
    #[error("falha no motor cognitivo determinístico: {0}")]
    EngineRejected(String),
    #[error(
        "consolidação Dream-RSI revertida atomicamente para rollback_ref {rollback_ref}: {reason}"
    )]
    DreamRsiRollbackTriggered {
        rollback_ref: String,
        reason: String,
    },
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
    /// Confiança nominal prevista em pontos-base (0..=10000) para consulta de calibração empírica.
    #[serde(default)]
    pub predicted_bps: Option<u16>,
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
    pub perception: PerceptionObservationSummary,
    pub worker_record: WorkerExecutionRecord,
    pub persisted_record_hash: Digest32,
    pub containment_decision: Option<ContainmentDecisionSummary>,
    #[serde(default)]
    pub tau_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acal_snapshot: Option<AcalMonitorSnapshot>,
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
    pub task: Option<PlanningTask>,
    #[serde(default)]
    pub candidate_plan_json: Option<String>,
    #[serde(default)]
    pub candidate_evidence_ref: Option<Digest32>,
    #[serde(default)]
    pub initial_facts: Vec<String>,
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
    pub baseline_ref: Digest32,
    pub candidate_ref: Digest32,
    pub rollback_ref: Digest32,
    pub baseline_traces: Vec<ShadowTraceEntry>,
    pub candidate_traces: Vec<ShadowTraceEntry>,
    /// Identificador da chave pública Ed25519 do avaliador isolado na allowlist do servidor.
    pub evaluator_key_id: String,
    #[serde(default)]
    pub min_accuracy_gain_bps: i32,
    #[serde(default)]
    pub max_ece_regression_bps: i32,
    #[serde(default)]
    pub cohort_id: Option<String>,
    /// Confiança nominal prevista em pontos-base (0..=10000) para avaliação metacognitiva calibrada.
    #[serde(default)]
    pub predicted_bps: Option<u16>,
    #[serde(default)]
    pub evidence_refs: Vec<Digest32>,
    #[serde(default)]
    pub protected_intent: Option<WorkIntent>,
    #[serde(default)]
    pub policy: Option<PolicyBinding>,
}

/// Resposta tipada da avaliação Dream-RSI em modo sombra.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowRsiResponse {
    pub proposal_digest: Digest32,
    pub accuracy_delta_bps: i32,
    pub ece_delta_bps: i32,
    pub candidate_recommended: bool,
    pub cases_evaluated: u32,
    pub uncertainty_bps: u16,
    pub metacognitive_assessment: MetacognitiveAssessmentSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acal_snapshot: Option<AcalMonitorSnapshot>,
    #[serde(default)]
    pub tau_label: String,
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
    pub perception: PerceptionObservationSummary,
    pub hydrated_evidence_refs: Vec<Digest32>,
    pub worker_record: WorkerExecutionRecord,
    pub persisted_record_hash: Digest32,
    pub containment_decision: Option<ContainmentDecisionSummary>,
    #[serde(default)]
    pub tau_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acal_snapshot: Option<AcalMonitorSnapshot>,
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

const WORLD_MODEL_ENVELOPE_KIND: &str = "arkhe/world-model-forecast/v1";
const AGENT_PLAN_ENVELOPE_KIND: &str = "arkhe/agent-plan-proposal/v1";
const SHADOW_RSI_ENVELOPE_KIND: &str = "arkhe/dream-rsi-shadow-proposal/v1";
const RAG_GROUNDING_ENVELOPE_KIND: &str = "arkhe/rag-grounding/v1";

impl HydratedEvidenceSnapshot {
    /// Constrói um `EvidenceReader` imutável da camada cognitiva a partir dos envelopes hidratados.
    pub fn to_evidence_reader(
        &self,
        extra_envelopes: &[EvidenceEnvelope],
    ) -> Result<SnapshotEvidenceReader, CognitiveOrchestrationError> {
        let mut combined: BTreeMap<Digest32, EvidenceEnvelope> = self.envelopes.clone();
        for env in extra_envelopes {
            combined.insert(env.record_hash, env.clone());
        }
        SnapshotEvidenceReader::from_snapshot(combined.into_values().collect())
            .map_err(|e| CognitiveOrchestrationError::EvidenceNotFound(e.to_string()))
    }
}

async fn hydrate_from_core_reader<E: CoreEvidenceReader>(
    reader: &E,
    evidence_refs: &[Digest32],
) -> Result<HydratedEvidenceSnapshot, CognitiveOrchestrationError> {
    let mut snapshot = HydratedEvidenceSnapshot::default();
    let mut seen = HashSet::with_capacity(evidence_refs.len());
    let mut unique_refs = Vec::with_capacity(evidence_refs.len());
    for &digest in evidence_refs {
        if !seen.insert(digest) {
            continue;
        }
        if digest == Digest32::ZERO {
            return Err(CognitiveOrchestrationError::InvalidInput(
                "referência de evidência não pode ser Digest32::ZERO".into(),
            ));
        }
        unique_refs.push(digest);
    }
    if unique_refs.is_empty() {
        return Ok(snapshot);
    }
    let mut fetched = reader
        .get_batch(&unique_refs)
        .await
        .map_err(CognitiveOrchestrationError::Storage)?;
    for digest in unique_refs {
        let envelope = fetched.remove(&digest).ok_or_else(|| {
            CognitiveOrchestrationError::EvidenceNotFound(format!(
                "envelope {} ausente no armazenamento de evidências",
                digest.to_hex()
            ))
        })?;
        snapshot.envelopes.insert(digest, envelope);
    }
    Ok(snapshot)
}

async fn persist_via_committer<E: CoreEvidenceReader + EvidenceCommitter>(
    store: &E,
    record: &WorkerExecutionRecord,
    kind: &str,
    subject: Digest32,
    policy_digest: Option<Digest32>,
) -> Result<Digest32, CognitiveOrchestrationError> {
    let payload_digest = record.digest();
    let mut seen = HashSet::with_capacity(record.evidence_refs.len());
    let unique_parents: Vec<Digest32> = record
        .evidence_refs
        .iter()
        .copied()
        .filter(|parent| seen.insert(*parent))
        .collect();
    let causal_parents = if unique_parents.is_empty() {
        Vec::new()
    } else {
        let existing = store
            .get_batch(&unique_parents)
            .await
            .map_err(CognitiveOrchestrationError::Storage)?;
        unique_parents
            .into_iter()
            .filter(|parent| existing.contains_key(parent))
            .collect()
    };
    let mut envelope = EvidenceEnvelope {
        record_hash: Digest32::ZERO,
        kind: kind.to_string(),
        subject,
        payload_digest,
        policy_digest,
        causal_parents,
    };
    envelope.record_hash = arkhe_wormgraph::WormGraph::compute_record_hash(&envelope);
    store
        .append_verified(envelope)
        .await
        .map_err(CognitiveOrchestrationError::Storage)
}

#[async_trait::async_trait]
impl CognitiveEvidenceStore for arkhe_wormgraph::WormGraph {
    async fn hydrate_snapshot(
        &self,
        evidence_refs: &[Digest32],
    ) -> Result<HydratedEvidenceSnapshot, CognitiveOrchestrationError> {
        hydrate_from_core_reader(self, evidence_refs).await
    }

    async fn persist_worker_record(
        &self,
        record: &WorkerExecutionRecord,
        kind: &str,
        subject: Digest32,
        policy_digest: Option<Digest32>,
    ) -> Result<Digest32, CognitiveOrchestrationError> {
        persist_via_committer(self, record, kind, subject, policy_digest).await
    }
}

#[async_trait::async_trait]
impl CognitiveEvidenceStore for arkhe_wormgraph::postgres::PgWormGraph {
    async fn hydrate_snapshot(
        &self,
        evidence_refs: &[Digest32],
    ) -> Result<HydratedEvidenceSnapshot, CognitiveOrchestrationError> {
        hydrate_from_core_reader(self, evidence_refs).await
    }

    async fn persist_worker_record(
        &self,
        record: &WorkerExecutionRecord,
        kind: &str,
        subject: Digest32,
        policy_digest: Option<Digest32>,
    ) -> Result<Digest32, CognitiveOrchestrationError> {
        persist_via_committer(self, record, kind, subject, policy_digest).await
    }
}

/// Provedor assíncrono de instantâneos de calibração empírica de coorte para `arkhe-world-model`.
#[async_trait::async_trait]
pub trait CohortCalibrationProvider: Send + Sync {
    async fn latest_cohort_snapshot(
        &self,
        cohort_id: &str,
    ) -> Result<Option<(CalibrationReport, Vec<EvidenceEnvelope>)>, CognitiveOrchestrationError>;
}

#[async_trait::async_trait]
impl CohortCalibrationProvider for CalibrationProjectionService {
    async fn latest_cohort_snapshot(
        &self,
        cohort_id: &str,
    ) -> Result<Option<(CalibrationReport, Vec<EvidenceEnvelope>)>, CognitiveOrchestrationError>
    {
        let cohort_digest =
            cohort_digest_for_id(cohort_id).map_err(CognitiveOrchestrationError::InvalidInput)?;
        let Some((_summary, report, report_envelope)) =
            self.latest_snapshot(cohort_digest)
                .await
                .map_err(|e| CognitiveOrchestrationError::Storage(e.to_string()))?
        else {
            return Ok(None);
        };
        Ok(Some((report, vec![report_envelope])))
    }
}

/// Provedor em memória de instantâneos de calibração verificados (para testes e runtimes embarcados).
#[derive(Debug, Default)]
pub struct InMemoryCalibrationProvider {
    cohorts: BTreeMap<String, (CalibrationReport, Vec<EvidenceEnvelope>)>,
}

impl InMemoryCalibrationProvider {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(
        &mut self,
        cohort_id: impl Into<String>,
        report: CalibrationReport,
        envelopes: Vec<EvidenceEnvelope>,
    ) {
        self.cohorts.insert(cohort_id.into(), (report, envelopes));
    }
}

#[async_trait::async_trait]
impl CohortCalibrationProvider for InMemoryCalibrationProvider {
    async fn latest_cohort_snapshot(
        &self,
        cohort_id: &str,
    ) -> Result<Option<(CalibrationReport, Vec<EvidenceEnvelope>)>, CognitiveOrchestrationError>
    {
        Ok(self.cohorts.get(cohort_id).cloned())
    }
}

/// Política de portão de calibração aplicada antes de persistir uma consolidação Dream-RSI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DreamRsiCalibrationGatePolicy {
    /// ECE máximo permitido na coorte calibrada pós-consolidação (bps).
    pub max_cohort_ece_bps: u16,
    /// Confiança empírica mínima exigida quando uma coorte calibrada é solicitada (bps).
    pub min_calibrated_confidence_bps: u16,
    /// Exige que `tau_label` não esteja rebaixado em `HOLD` (OOD/regime-shift).
    pub reject_on_tau_hold: bool,
}

impl Default for DreamRsiCalibrationGatePolicy {
    fn default() -> Self {
        Self {
            max_cohort_ece_bps: 1_500,
            min_calibrated_confidence_bps: 5_000,
            reject_on_tau_hold: true,
        }
    }
}

/// Veredito determinístico do portão de calibração e rollback atômico Dream-RSI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[must_use = "veredito de consolidação Dream-RSI deve ser verificado antes de qualquer persistência"]
pub enum DreamRsiConsolidationVerdict {
    /// Calibração e veredito pós-consolidação aprovados; seguro para commit atômico.
    CommitApproved,
    /// Degradação detectada: rollback atômico acionado sem mutação parcial persistida.
    RollbackTriggered {
        rollback_ref: Digest32,
        reason: String,
    },
}

/// Contrato fail-closed que protege a consolidação Dream-RSI antes de qualquer
/// persistência, exigindo rollback atômico caso a calibração ou o veredito
/// pós-consolidação degradem.
pub trait DreamRsiConsolidationGate: Send + Sync {
    #[allow(clippy::too_many_arguments)]
    fn evaluate_post_consolidation(
        &self,
        rollback_ref: Digest32,
        candidate_recommended: bool,
        accuracy_delta_bps: i32,
        ece_delta_bps: i32,
        max_ece_regression_bps: i32,
        cohort_requested: bool,
        assessment: &MetacognitiveAssessmentSummary,
        tau_label: &str,
    ) -> DreamRsiConsolidationVerdict;
}

/// Implementação padrão do portão de calibração com rollback atômico para Dream-RSI.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CalibratedDreamRsiGate {
    policy: DreamRsiCalibrationGatePolicy,
}

impl CalibratedDreamRsiGate {
    pub const fn new(policy: DreamRsiCalibrationGatePolicy) -> Self {
        Self { policy }
    }

    pub const fn policy(&self) -> DreamRsiCalibrationGatePolicy {
        self.policy
    }
}

impl DreamRsiConsolidationGate for CalibratedDreamRsiGate {
    fn evaluate_post_consolidation(
        &self,
        rollback_ref: Digest32,
        candidate_recommended: bool,
        accuracy_delta_bps: i32,
        ece_delta_bps: i32,
        max_ece_regression_bps: i32,
        cohort_requested: bool,
        assessment: &MetacognitiveAssessmentSummary,
        tau_label: &str,
    ) -> DreamRsiConsolidationVerdict {
        if rollback_ref == Digest32::ZERO {
            return DreamRsiConsolidationVerdict::RollbackTriggered {
                rollback_ref,
                reason: "rollback_ref ausente ou zerado impede consolidação segura".into(),
            };
        }
        if self.policy.reject_on_tau_hold && tau_label.trim().eq_ignore_ascii_case("HOLD") {
            return DreamRsiConsolidationVerdict::RollbackTriggered {
                rollback_ref,
                reason: "regime-shift / OOD ativo (τ=HOLD): consolidação Dream-RSI bloqueada"
                    .into(),
            };
        }
        if !candidate_recommended {
            return DreamRsiConsolidationVerdict::RollbackTriggered {
                rollback_ref,
                reason: format!(
                    "veredito pós-consolidação degradou (accuracy_delta_bps={accuracy_delta_bps}, ece_delta_bps={ece_delta_bps})"
                ),
            };
        }
        if ece_delta_bps > max_ece_regression_bps {
            return DreamRsiConsolidationVerdict::RollbackTriggered {
                rollback_ref,
                reason: format!(
                    "regressão de calibração ECE pós-consolidação ({ece_delta_bps} bps > limite {max_ece_regression_bps} bps)"
                ),
            };
        }
        if cohort_requested {
            if assessment.calibration_status != HistoryStatus::DescriptiveMetricsAvailable {
                return DreamRsiConsolidationVerdict::RollbackTriggered {
                    rollback_ref,
                    reason:
                        "coorte calibrada solicitada sem histórico suficiente para validar consolidação"
                            .into(),
                };
            }
            if let Some(cohort_ece_bps) = assessment.expected_calibration_error_bps {
                if cohort_ece_bps > self.policy.max_cohort_ece_bps {
                    return DreamRsiConsolidationVerdict::RollbackTriggered {
                        rollback_ref,
                        reason: format!(
                            "ECE da coorte calibrada ({cohort_ece_bps} bps) excede teto do portão ({} bps)",
                            self.policy.max_cohort_ece_bps
                        ),
                    };
                }
            }
            match assessment.confidence_bps {
                Some(conf) if conf >= self.policy.min_calibrated_confidence_bps => {}
                Some(conf) => {
                    return DreamRsiConsolidationVerdict::RollbackTriggered {
                        rollback_ref,
                        reason: format!(
                            "confiança empírica calibrada ({conf} bps) abaixo do piso ({} bps)",
                            self.policy.min_calibrated_confidence_bps
                        ),
                    };
                }
                None => {
                    return DreamRsiConsolidationVerdict::RollbackTriggered {
                        rollback_ref,
                        reason: "confiança empírica calibrada indisponível para a coorte".into(),
                    };
                }
            }
        }
        DreamRsiConsolidationVerdict::CommitApproved
    }
}

/// Carrega e valida em modo fail-closed `models/client.toml` e o arquivo de pin
/// referenciado (`models/pins/verified-baseline.toml`), rejeitando `unpinned`,
/// `snapshot` vazio, aliases mutáveis ou qualquer flag de autoridade `true`.
pub fn load_verified_model_client_config(
    client_toml_path: &Path,
) -> Result<(ModelClientConfig, VerifiedModelPinConfig), ModelPinError> {
    let raw_client = std::fs::read_to_string(client_toml_path).map_err(|err| {
        ModelPinError::MalformedConfig(format!(
            "falha ao ler '{}' : {err}",
            client_toml_path.display()
        ))
    })?;
    let client_cfg = ModelClientConfig::parse_toml_str(&raw_client)?;
    let pin_path = client_toml_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(&client_cfg.pin);
    let raw_pin = std::fs::read_to_string(&pin_path).map_err(|err| {
        ModelPinError::MalformedConfig(format!(
            "falha ao ler arquivo de pin '{}' : {err}",
            pin_path.display()
        ))
    })?;
    let pin_cfg = VerifiedModelPinConfig::parse_toml_str(&raw_pin)?;
    Ok((client_cfg, pin_cfg))
}

/// Adaptador que conecta um [`ModelProvider`] concreto à porta [`PinnedInferencePort`]
/// preservando a barreira estrita de não-autoridade do substrato M3
/// (`holds_keys=false`, `writes_evidence=false`, `releases_effect=false`).
pub struct PinnedModelProviderAdapter<P: ModelProvider> {
    provider: P,
    pin_config: VerifiedModelPinConfig,
    holds_keys: bool,
    writes_evidence: bool,
    releases_effect: bool,
    revoked_in_registry: bool,
}

impl<P: ModelProvider> PinnedModelProviderAdapter<P> {
    /// Constrói um adaptador validando fail-closed o `VerifiedModelPinConfig` na criação.
    pub fn new(provider: P, pin_config: VerifiedModelPinConfig) -> Result<Self, ModelPinError> {
        pin_config.validate()?;
        Ok(Self {
            provider,
            pin_config,
            holds_keys: false,
            writes_evidence: false,
            releases_effect: false,
            revoked_in_registry: false,
        })
    }

    /// Constrói um adaptador sem pré-validação na criação para testar a rejeição
    /// fail-closed da barreira M2 -> M3 em tempo de execução antes do `ContainmentGate`.
    pub fn with_unvalidated_pin(provider: P, pin_config: VerifiedModelPinConfig) -> Self {
        Self {
            provider,
            pin_config,
            holds_keys: false,
            writes_evidence: false,
            releases_effect: false,
            revoked_in_registry: false,
        }
    }

    /// Marca se o modelo foi revogado no `ModelRegistry` (fail-closed quando `true`).
    pub fn with_revoked_in_registry(mut self, revoked: bool) -> Self {
        self.revoked_in_registry = revoked;
        self
    }

    /// Configura explicitamente as flags de autoridade declaradas pelo substrato
    /// (qualquer valor `true` provoca rejeição fail-closed antes de M4).
    pub fn with_authority_flags(
        mut self,
        holds_keys: bool,
        writes_evidence: bool,
        releases_effect: bool,
    ) -> Self {
        self.holds_keys = holds_keys;
        self.writes_evidence = writes_evidence;
        self.releases_effect = releases_effect;
        self
    }
}

impl<P: ModelProvider> PinnedInferencePort for PinnedModelProviderAdapter<P> {
    fn pin_config(&self) -> &VerifiedModelPinConfig {
        &self.pin_config
    }

    fn model_family(&self) -> &str {
        self.provider.model_family()
    }

    fn holds_keys(&self) -> bool {
        self.holds_keys
    }

    fn writes_evidence(&self) -> bool {
        self.writes_evidence
    }

    fn releases_effect(&self) -> bool {
        self.releases_effect
    }

    fn is_revoked_in_registry(&self) -> bool {
        self.revoked_in_registry
    }

    fn infer_proposal<'a>(
        &'a self,
        request: &'a ModelRequest,
    ) -> ModelFuture<'a, Result<ModelProposal, ModelProviderError>> {
        Box::pin(async move {
            self.validate_non_authority_boundary()
                .map_err(|err| ModelProviderError::Rejected(err.to_string()))?;
            let expected_pin = self
                .pin_config
                .weight_pin()
                .map_err(|err| ModelProviderError::Rejected(err.to_string()))?;
            let proposal = self.provider.propose(request).await?;
            if proposal.model_id != self.pin_config.id {
                return Err(ModelProviderError::Rejected(format!(
                    "model_id da proposta '{}' diverge do pin verificado '{}'",
                    proposal.model_id, self.pin_config.id
                )));
            }
            if proposal.is_unattested_remote() || proposal.weight_pin != expected_pin {
                return Err(ModelProviderError::Rejected(
                    "weight_pin da proposta diverge do digest SHA-256 verificado do pin".into(),
                ));
            }
            Ok(proposal)
        })
    }
}

/// Verifica um [`AttestationProof`] via [`SemanticInferenceRouter`] vinculando
/// a requisição M2 e a proposta M3 a um [`RoutedInferenceEnvelope`] com raiz não-zero.
pub fn verify_routed_inference_envelope(
    router: &SemanticInferenceRouter,
    session_id: &str,
    request: &ModelRequest,
    proposal: &ModelProposal,
    proof: AttestationProof,
) -> Result<RoutedInferenceEnvelope, CognitiveOrchestrationError> {
    let output_digest =
        Digest32::blake3(b"AKG:M3:PROPOSAL:v1\0", proposal.output_payload.as_bytes());
    let envelope = router
        .route_inference(session_id, request.request_digest, output_digest, proof)
        .map_err(|err| {
            CognitiveOrchestrationError::ModelPinRejected(format!(
                "falha na verificação do RoutedInferenceEnvelope no SemanticInferenceRouter: {err}"
            ))
        })?;
    if envelope.inference_root == Digest32::ZERO {
        return Err(CognitiveOrchestrationError::ModelPinRejected(
            "RoutedInferenceEnvelope retornou inference_root zerado".into(),
        ));
    }
    Ok(envelope)
}

/// Serviço concreto de orquestração cognitiva determinística do `arkhe-runtime`.
///
/// Hidrata instantâneos imutáveis de evidências, executa `arkhe-perception`,
/// `arkhe-rag::ground_retrieved`, `LinearScmBaselineSimulator`, `TopologicalDagPlanner`,
/// `verified_plan::plan_verified`, `dream_rsi::evaluate_shadow_traces` e
/// `arkhe-metacognition::assess_with_snapshot`, persiste todos os `WorkerExecutionRecord`s
/// e aplica `ContainmentGate` de forma fail-closed em toda saída protegida.
pub struct DeterministicCognitiveOrchestrator<G, S>
where
    G: ContainmentAuthorizer + Send + Sync,
    S: CognitiveEvidenceStore + Send + Sync,
{
    gate: G,
    store: Arc<S>,
    simulator: LinearScmBaselineSimulator,
    planner: TopologicalDagPlanner,
    calibration: Option<Arc<dyn CohortCalibrationProvider>>,
    trusted_evaluator_keys: HashMap<String, [u8; 32]>,
    acal_monitor: Option<Arc<dyn AcalMonitor>>,
    dream_rsi_gate: Arc<dyn DreamRsiConsolidationGate>,
    pinned_model_port: Option<Arc<dyn PinnedInferencePort>>,
    inference_router: Option<Arc<SemanticInferenceRouter>>,
    require_pinned_model: bool,
}

impl<R, S> DeterministicCognitiveOrchestrator<ContainmentGate<R>, S>
where
    R: PolicyResolver + Send + Sync,
    S: CognitiveEvidenceStore + Send + Sync,
{
    pub fn new(gate: ContainmentGate<R>, store: Arc<S>) -> Self {
        Self::with_authorizer(gate, store)
    }
}

impl<G, S> DeterministicCognitiveOrchestrator<G, S>
where
    G: ContainmentAuthorizer + Send + Sync,
    S: CognitiveEvidenceStore + Send + Sync,
{
    pub fn with_authorizer(gate: G, store: Arc<S>) -> Self {
        Self {
            gate,
            store,
            simulator: LinearScmBaselineSimulator::new(),
            planner: TopologicalDagPlanner,
            calibration: None,
            trusted_evaluator_keys: HashMap::new(),
            acal_monitor: None,
            dream_rsi_gate: Arc::new(CalibratedDreamRsiGate::default()),
            pinned_model_port: None,
            inference_router: None,
            require_pinned_model: false,
        }
    }

    /// Conecta a porta de inferência pinada M3 (somente proposta, sem autoridade)
    /// para o caminho de planejamento M2 -> M3 (INT-04).
    pub fn with_pinned_model_port(mut self, port: Arc<dyn PinnedInferencePort>) -> Self {
        self.pinned_model_port = Some(port);
        self.require_pinned_model = true;
        self
    }

    /// Exige substrato M3 pinado no caminho aberto de planejamento (remove fallback
    /// implícito sem modelo quando `required=true`).
    pub fn with_require_pinned_model(mut self, required: bool) -> Self {
        self.require_pinned_model = required;
        self
    }

    /// Conecta o [`SemanticInferenceRouter`] para verificação de `RoutedInferenceEnvelope`.
    pub fn with_inference_router(mut self, router: Arc<SemanticInferenceRouter>) -> Self {
        self.inference_router = Some(router);
        self
    }

    async fn invoke_pinned_model_for_plan(
        &self,
        intent: &WorkIntent,
        prompt: &str,
        proof: Option<AttestationProof>,
    ) -> Result<
        (PinnedModelProposalInput, Option<RoutedInferenceEnvelope>),
        CognitiveOrchestrationError,
    > {
        let Some(ref port) = self.pinned_model_port else {
            return Err(CognitiveOrchestrationError::ModelPinRejected(
                "substrato M3 pinado obrigatório ausente no planejamento aberto (fallback implícito sem modelo proibido)".into(),
            ));
        };

        // Fail-closed ANTES do ContainmentGate (M4): valida pin, revogação e barreira de não-autoridade.
        if let Err(err) = port.validate_non_authority_boundary() {
            return Err(match err {
                ModelPinError::AuthorityBoundaryViolation { .. } => {
                    CognitiveOrchestrationError::ModelAuthorityViolation(err.to_string())
                }
                other => CognitiveOrchestrationError::ModelPinRejected(other.to_string()),
            });
        }

        let pin_config = port.pin_config().clone();
        let expected_weight_pin = pin_config
            .weight_pin()
            .map_err(|err| CognitiveOrchestrationError::ModelPinRejected(err.to_string()))?;

        let mut req_material = Vec::new();
        req_material.extend_from_slice(&intent.digest().0);
        req_material.extend_from_slice(b"\0");
        req_material.extend_from_slice(prompt.as_bytes());
        let model_request = ModelRequest {
            request_digest: Digest32::blake3(b"AKG:M2:MODEL_REQUEST:v1\0", &req_material),
            prompt: prompt.to_string(),
            system_prompt: Some("M2->M3 proposal-only non-authoritative substrate".into()),
            payload_json: None,
            max_output_tokens: Some(512),
        };

        let proposal = port
            .infer_proposal(&model_request)
            .await
            .map_err(|err| CognitiveOrchestrationError::ModelPinRejected(err.to_string()))?;

        if proposal.model_id != pin_config.id {
            return Err(CognitiveOrchestrationError::ModelPinRejected(format!(
                "model_id da proposta '{}' diverge do pin '{}'",
                proposal.model_id, pin_config.id
            )));
        }
        if proposal.is_unattested_remote() || proposal.weight_pin != expected_weight_pin {
            return Err(CognitiveOrchestrationError::ModelPinRejected(
                "weight_pin da proposta M3 diverge do digest SHA-256 verificado".into(),
            ));
        }

        let session_id = intent.digest().to_hex();
        let routed_envelope = match (proof, &self.inference_router) {
            (Some(proof), Some(router)) => Some(verify_routed_inference_envelope(
                router,
                &session_id,
                &model_request,
                &proposal,
                proof,
            )?),
            (Some(_), None) => {
                return Err(CognitiveOrchestrationError::ModelPinRejected(
                    "AttestationProof fornecido sem SemanticInferenceRouter configurado".into(),
                ));
            }
            (None, _) => None,
        };
        let routed_inference_root = routed_envelope.as_ref().map(|env| env.inference_root);

        Ok((
            PinnedModelProposalInput {
                pin_config,
                proposal,
                routed_inference_root,
            },
            routed_envelope,
        ))
    }

    /// Executa o planejamento restrito M2 -> M3 com prompt e prova de atestação opcionais
    /// verificados no [`SemanticInferenceRouter`], preservando a barreira fail-closed
    /// antes do `ContainmentGate` (M4).
    pub async fn plan_constrained_with_inference_proof(
        &self,
        request: ConstrainedPlanRequest,
        model_prompt: Option<&str>,
        proof: Option<AttestationProof>,
    ) -> Result<
        (ConstrainedPlanResponse, Option<RoutedInferenceEnvelope>),
        CognitiveOrchestrationError,
    > {
        let mut refs = request.evidence_refs.clone();
        if let Some(cand_ref) = request.candidate_evidence_ref {
            refs.push(cand_ref);
        }
        let hydrated = self.store.hydrate_snapshot(&refs).await?;

        let mut routed_envelope = None;
        let (plan, record) = if let (Some(cand_json), Some(cand_ref)) = (
            request.candidate_plan_json.as_deref(),
            request.candidate_evidence_ref,
        ) {
            let reader = hydrated.to_evidence_reader(&[])?;
            plan_verified(
                &request.intent,
                cand_ref,
                cand_json.as_bytes(),
                &request.initial_facts,
                &reader,
            )
            .map_err(|e| CognitiveOrchestrationError::EngineRejected(e.to_string()))?
        } else if let Some(ref task) = request.task {
            if self.require_pinned_model || self.pinned_model_port.is_some() || proof.is_some() {
                let effective_prompt = model_prompt.unwrap_or(&task.task_id);
                let (pinned_input, envelope) = self
                    .invoke_pinned_model_for_plan(&request.intent, effective_prompt, proof)
                    .await?;
                routed_envelope = envelope;
                self.planner
                    .plan_task_with_pinned_model(&request.intent, task, &pinned_input)
                    .map_err(|err| match err {
                        PlanningError::ModelAuthorityViolation(msg) => {
                            CognitiveOrchestrationError::ModelAuthorityViolation(msg)
                        }
                        PlanningError::InvalidModelPin(msg)
                        | PlanningError::ModelProviderRejected(msg) => {
                            CognitiveOrchestrationError::ModelPinRejected(msg)
                        }
                        PlanningError::MissingPinnedModelProvider => {
                            CognitiveOrchestrationError::ModelPinRejected(err.to_string())
                        }
                        other => CognitiveOrchestrationError::EngineRejected(other.to_string()),
                    })?
            } else {
                self.planner
                    .plan_task(&request.intent, task)
                    .map_err(|e| CognitiveOrchestrationError::EngineRejected(e.to_string()))?
            }
        } else {
            return Err(CognitiveOrchestrationError::InvalidInput(
                "informe 'task' (DAG determinístico) ou ('candidate_plan_json' + 'candidate_evidence_ref')"
                    .into(),
            ));
        };

        let has_protected_step = plan.steps.iter().any(|s| s.protected);
        let requires_containment = has_protected_step
            || classify(&request.intent.intent_type) == Classification::Protected;

        let policy_digest = request.policy.as_ref().map(|p| p.policy_digest);
        let persisted_record_hash = self
            .store
            .persist_worker_record(
                &record,
                AGENT_PLAN_ENVELOPE_KIND,
                request.intent.digest(),
                policy_digest,
            )
            .await?;

        self.observe_acal_route("/v1/cognition/plan", &record);

        let containment_decision = if requires_containment {
            Some(self.enforce_containment(&request.intent, request.policy.as_ref(), &record)?)
        } else {
            None
        };

        let steps = plan
            .steps
            .into_iter()
            .map(|s| PlanStepSummary {
                action: s.action,
                protected: s.protected,
            })
            .collect();

        Ok((
            ConstrainedPlanResponse {
                plan_digest: plan.plan_digest,
                steps,
                requires_containment,
                worker_record: record,
                persisted_record_hash,
                containment_decision,
            },
            routed_envelope,
        ))
    }

    pub fn with_trusted_evaluator_keys(
        mut self,
        trusted_evaluator_keys: HashMap<String, [u8; 32]>,
    ) -> Self {
        self.trusted_evaluator_keys = trusted_evaluator_keys;
        self
    }

    pub fn with_simulator(mut self, simulator: LinearScmBaselineSimulator) -> Self {
        self.simulator = simulator;
        self
    }

    pub fn with_calibration_provider(
        mut self,
        provider: Arc<dyn CohortCalibrationProvider>,
    ) -> Self {
        self.calibration = Some(provider);
        self
    }

    /// Conecta o serviço observacional [`AcalMonitor`] compartilhado sem conceder
    /// autoridade de autorização fora do `ContainmentGate`.
    pub fn with_acal_monitor(mut self, monitor: Arc<dyn AcalMonitor>) -> Self {
        self.acal_monitor = Some(monitor);
        self
    }

    pub fn with_dream_rsi_consolidation_gate(
        mut self,
        gate: Arc<dyn DreamRsiConsolidationGate>,
    ) -> Self {
        self.dream_rsi_gate = gate;
        self
    }

    /// Retorna o monitor ACAL observacional acoplado, se configurado.
    pub fn acal_monitor(&self) -> Option<&Arc<dyn AcalMonitor>> {
        self.acal_monitor.as_ref()
    }

    fn observe_acal_route(&self, route: &str, record: &WorkerExecutionRecord) {
        if let Some(ref monitor) = self.acal_monitor {
            let obs = monitor.observe_cognitive_route_step(
                route,
                arkhe_core::Digest32(record.digest().0),
                record.confidence_bps,
            );
            tracing::debug!(
                service = "arkhe-runtime",
                acal_route = %obs.route,
                acal_step_index = obs.step_index,
                acal_monitored_evaluations = obs.monitored_evaluations,
                acal_tau_label = %obs.tau_label,
                acal_effective_noise = obs.effective_noise,
                "observação ACAL registrada na rota cognitiva sem alterar ContainmentGate"
            );
        }
    }

    fn current_acal_snapshot(&self) -> Option<AcalMonitorSnapshot> {
        self.acal_monitor.as_ref().map(|m| m.snapshot())
    }
    fn enforce_containment(
        &self,
        intent: &WorkIntent,
        policy: Option<&PolicyBinding>,
        record: &WorkerExecutionRecord,
    ) -> Result<ContainmentDecisionSummary, CognitiveOrchestrationError> {
        let Some(policy) = policy else {
            return Err(CognitiveOrchestrationError::ContainmentRejected(
                "política obrigatória ausente para autorização no ContainmentGate".into(),
            ));
        };
        match self.gate.authorize_cognition(intent, record, policy) {
            AuthorizationDecision::Allow { authorization_ref } => {
                Ok(ContainmentDecisionSummary::Allow { authorization_ref })
            }
            AuthorizationDecision::Reject { reason } => {
                Err(CognitiveOrchestrationError::ContainmentRejected(reason))
            }
        }
    }
}

#[async_trait::async_trait]
impl<G, S> CognitiveOrchestrationEngine for DeterministicCognitiveOrchestrator<G, S>
where
    G: ContainmentAuthorizer + Send + Sync,
    S: CognitiveEvidenceStore + Send + Sync,
{
    async fn simulate_causal(
        &self,
        request: CausalSimulationRequest,
    ) -> Result<CausalSimulationResponse, CognitiveOrchestrationError> {
        let scenario_bytes = serde_json::to_vec(&request.scenario).map_err(|e| {
            CognitiveOrchestrationError::InvalidInput(format!("cenário causal inválido: {e}"))
        })?;
        let (perception_obs, perception_record) = arkhe_perception::observe(&scenario_bytes, None);
        let perception = PerceptionObservationSummary {
            input_digest: perception_obs.input_digest,
            representation_digest: perception_obs.representation_digest,
            rejected: perception_obs.rejected,
            feature_count: perception_obs.feature_count,
            observation_record_digest: perception_record.digest(),
        };

        let hydrated = self.store.hydrate_snapshot(&request.evidence_refs).await?;
        let calibration_bundle = match (&request.cohort_id, &self.calibration) {
            (Some(cohort_id), Some(provider)) => provider.latest_cohort_snapshot(cohort_id).await?,
            _ => None,
        };

        let (outcome, mut record) =
            if let Some((ref report, ref cal_envelopes)) = calibration_bundle {
                let reader = hydrated.to_evidence_reader(cal_envelopes)?;
                let predicted_bps = request.predicted_bps.unwrap_or(8_000);
                self.simulator
                    .simulate_causal_calibrated(
                        &request.scenario,
                        Some(CalibrationSnapshotContext {
                            report: Some(report),
                            predicted_bps,
                            evidence: &reader,
                        }),
                    )
                    .map_err(|e| CognitiveOrchestrationError::EngineRejected(e.to_string()))?
            } else {
                self.simulator
                    .simulate_causal_calibrated(&request.scenario, None)
                    .map_err(|e| CognitiveOrchestrationError::EngineRejected(e.to_string()))?
            };
        if !record
            .evidence_refs
            .contains(&perception.representation_digest)
        {
            record.evidence_refs.push(perception.representation_digest);
        }

        let policy_digest = request.policy.as_ref().map(|p| p.policy_digest);
        let persisted_record_hash = self
            .store
            .persist_worker_record(
                &record,
                WORLD_MODEL_ENVELOPE_KIND,
                outcome.scenario_digest,
                policy_digest,
            )
            .await?;

        self.observe_acal_route("/v1/cognition/simulate", &record);

        let containment_decision = if let Some(ref intent) = request.protected_intent {
            Some(self.enforce_containment(intent, request.policy.as_ref(), &record)?)
        } else {
            None
        };

        let acal_snapshot = self.current_acal_snapshot();
        let tau_label = derive_tau_label(outcome.calibration_status, acal_snapshot.as_ref());

        Ok(CausalSimulationResponse {
            target_variable: outcome.target_variable,
            predicted_value_bps: outcome.predicted_value_bps,
            node_values_bps: outcome.node_values_bps,
            topological_order: outcome.topological_order,
            uncertainty_bps: outcome.uncertainty_bps,
            confidence_bps: outcome.confidence_bps,
            calibration_status: outcome.calibration_status,
            capability_tier: outcome.capability_tier,
            scenario_digest: outcome.scenario_digest,
            forecast_digest: outcome.forecast_digest,
            perception,
            worker_record: record,
            persisted_record_hash,
            containment_decision,
            tau_label,
            acal_snapshot,
        })
    }

    async fn plan_constrained(
        &self,
        request: ConstrainedPlanRequest,
    ) -> Result<ConstrainedPlanResponse, CognitiveOrchestrationError> {
        let (response, _) = self
            .plan_constrained_with_inference_proof(request, None, None)
            .await?;
        Ok(response)
    }

    async fn evaluate_shadow_rsi(
        &self,
        request: ShadowRsiRequest,
    ) -> Result<ShadowRsiResponse, CognitiveOrchestrationError> {
        if self.trusted_evaluator_keys.is_empty() {
            return Err(CognitiveOrchestrationError::EvaluatorAllowlistUnconfigured(
                format!(
                    "configure {SHADOW_RSI_EVALUATOR_PUBKEYS_ENV} no servidor para habilitar /v1/cognition/shadow-rsi"
                ),
            ));
        }
        let key_id = request.evaluator_key_id.trim();
        if key_id.is_empty() || key_id != request.evaluator_key_id {
            return Err(CognitiveOrchestrationError::UntrustedEvaluatorKey(
                "evaluator_key_id ausente ou inválido".into(),
            ));
        }
        let &evaluator_pk = self.trusted_evaluator_keys.get(key_id).ok_or_else(|| {
            CognitiveOrchestrationError::UntrustedEvaluatorKey(format!(
                "evaluator_key_id '{key_id}' não pertence à allowlist de avaliadores confiáveis"
            ))
        })?;

        let mut all_refs = request.evidence_refs.clone();
        all_refs.push(request.baseline_ref);
        all_refs.push(request.candidate_ref);
        all_refs.push(request.rollback_ref);
        for trace in request
            .baseline_traces
            .iter()
            .chain(request.candidate_traces.iter())
        {
            all_refs.push(trace.attestation_record_ref);
        }

        let hydrated = self.store.hydrate_snapshot(&all_refs).await?;
        let calibration_bundle = match (&request.cohort_id, &self.calibration) {
            (Some(cohort_id), Some(provider)) => provider.latest_cohort_snapshot(cohort_id).await?,
            _ => None,
        };
        let cal_envelopes = calibration_bundle
            .as_ref()
            .map(|(_, envs)| envs.as_slice())
            .unwrap_or(&[]);
        let reader = hydrated.to_evidence_reader(cal_envelopes)?;

        let shadow_input = ShadowRunInput {
            baseline_ref: request.baseline_ref,
            candidate_ref: request.candidate_ref,
            rollback_ref: request.rollback_ref,
            baseline_traces: request.baseline_traces,
            candidate_traces: request.candidate_traces,
            min_accuracy_gain_bps: request.min_accuracy_gain_bps,
            max_ece_regression_bps: request.max_ece_regression_bps,
        };

        let (comparison, mut record) =
            evaluate_shadow_traces(&shadow_input, &evaluator_pk, &reader)
                .map_err(|e| CognitiveOrchestrationError::EngineRejected(e.to_string()))?;

        let (assessment, meta_record) = assess_with_snapshot(
            record.input_digest,
            record.output_digest,
            record.evidence_refs.clone(),
            Some(CalibrationSnapshotContext {
                report: calibration_bundle.as_ref().map(|(report, _)| report),
                predicted_bps: request.predicted_bps.unwrap_or(8_000),
                evidence: &reader,
            }),
        );
        for evidence_ref in &meta_record.evidence_refs {
            if !record.evidence_refs.contains(evidence_ref) {
                record.evidence_refs.push(*evidence_ref);
            }
        }
        record.confidence_bps = assessment.confidence_bps;
        record.uncertainty_note = Some(assessment.uncertainty.clone());
        let acal_snapshot = self.current_acal_snapshot();
        let tau_label = derive_tau_label(assessment.calibration_status, acal_snapshot.as_ref());
        let metacognitive_assessment = MetacognitiveAssessmentSummary {
            confidence_bps: assessment.confidence_bps,
            evidence_coverage_bps: assessment.evidence_coverage_bps,
            brier_score_ppm: assessment.brier_score_ppm,
            expected_calibration_error_bps: assessment.expected_calibration_error_bps,
            calibration_status: assessment.calibration_status,
            sample_count: assessment.sample_count,
            uncertainty: assessment.uncertainty,
            assessment_record_digest: meta_record.digest(),
            tau_label: tau_label.clone(),
            acal_snapshot: acal_snapshot.clone(),
        };

        let proposal_digest = record.output_digest;
        let policy_digest = request.policy.as_ref().map(|p| p.policy_digest);
        let rollback_ref = request.rollback_ref;

        // Portão de calibração fail-closed com rollback atômico antes de qualquer persistência:
        // nenhuma mutação parcial é gravada se a calibração, τ=HOLD ou o veredito degradarem.
        match self.dream_rsi_gate.evaluate_post_consolidation(
            rollback_ref,
            comparison.recommended_for_review,
            comparison.accuracy_delta_bps,
            comparison.ece_delta_bps,
            request.max_ece_regression_bps,
            request.cohort_id.is_some(),
            &metacognitive_assessment,
            &tau_label,
        ) {
            DreamRsiConsolidationVerdict::CommitApproved => {}
            DreamRsiConsolidationVerdict::RollbackTriggered {
                rollback_ref,
                reason,
            } => {
                return Err(CognitiveOrchestrationError::DreamRsiRollbackTriggered {
                    rollback_ref: rollback_ref.to_hex(),
                    reason,
                });
            }
        }

        // ContainmentGate avaliado antes do commit no armazenamento para garantir atomicidade
        // e emissão determinística de recibo de rollback/denial vinculado a rollback_ref.
        let containment_decision = if let Some(ref intent) = request.protected_intent {
            Some(
                self.enforce_containment(intent, request.policy.as_ref(), &record)
                    .map_err(|err| match err {
                        CognitiveOrchestrationError::ContainmentRejected(reason) => {
                            let rollback_hex = rollback_ref.to_hex();
                            let receipt_digest = Digest32::blake3(
                                b"arkhe:cognition:shadow-rsi:rollback-denial-receipt:v1\0",
                                format!(
                                    "rollback_ref={rollback_hex};proposal_digest={};verdict=DENY;reason={reason}",
                                    proposal_digest.to_hex(),
                                )
                                .as_bytes(),
                            );
                            CognitiveOrchestrationError::ContainmentRejected(format!(
                                "{reason} (rollback_ref={rollback_hex}, rollback_receipt={})",
                                receipt_digest.to_hex()
                            ))
                        }
                        other => other,
                    })?,
            )
        } else {
            None
        };

        let persisted_record_hash = self
            .store
            .persist_worker_record(
                &record,
                SHADOW_RSI_ENVELOPE_KIND,
                proposal_digest,
                policy_digest,
            )
            .await?;

        self.observe_acal_route("/v1/cognition/shadow-rsi", &record);

        Ok(ShadowRsiResponse {
            proposal_digest,
            accuracy_delta_bps: comparison.accuracy_delta_bps,
            ece_delta_bps: comparison.ece_delta_bps,
            candidate_recommended: comparison.recommended_for_review,
            cases_evaluated: comparison.candidate.total_tasks,
            uncertainty_bps: comparison.uncertainty_bps,
            metacognitive_assessment,
            acal_snapshot,
            tau_label,
            worker_record: record,
            persisted_record_hash,
            containment_decision,
        })
    }

    async fn ground_rag(
        &self,
        request: RagGroundRequest,
    ) -> Result<RagGroundResponse, CognitiveOrchestrationError> {
        if request.tenant.trim().is_empty() || request.tenant != request.tenant.trim() {
            return Err(CognitiveOrchestrationError::InvalidInput(
                "tenant deve ser não vazio e sem espaços nas extremidades".into(),
            ));
        }
        if request.subject.trim().is_empty() || request.subject != request.subject.trim() {
            return Err(CognitiveOrchestrationError::InvalidInput(
                "subject deve ser não vazio e sem espaços nas extremidades".into(),
            ));
        }
        if request.documents.is_empty() {
            return Err(CognitiveOrchestrationError::InvalidInput(
                "ao menos um documento é obrigatório para indexação determinística".into(),
            ));
        }

        // Isolamento estrito de tenant (fail-closed): rejeita qualquer documento de outro tenant.
        for doc in &request.documents {
            if doc.tenant != request.tenant {
                return Err(CognitiveOrchestrationError::TenantViolation(format!(
                    "documento '{}' pertence ao tenant '{}', mas a consulta exige '{}'",
                    doc.id, doc.tenant, request.tenant
                )));
            }
        }

        let hydrated = self.store.hydrate_snapshot(&request.evidence_refs).await?;
        let hydrated_evidence_refs: Vec<Digest32> = hydrated.envelopes.keys().copied().collect();
        let (perception_obs, perception_record) =
            arkhe_perception::observe(request.query.as_bytes(), None);
        let perception = PerceptionObservationSummary {
            input_digest: perception_obs.input_digest,
            representation_digest: perception_obs.representation_digest,
            rejected: perception_obs.rejected,
            feature_count: perception_obs.feature_count,
            observation_record_digest: perception_record.digest(),
        };

        let docs: Vec<Document> = request
            .documents
            .iter()
            .map(|d| Document::new(d.id.clone(), d.text.clone()))
            .collect();
        let index =
            Bm25Index::new(docs, 1.5, 0.75).map_err(CognitiveOrchestrationError::EngineRejected)?;

        let top_k = request.top_k.unwrap_or(5).max(1);
        let hits = index.search(&request.query, top_k);

        let mut citations = Vec::with_capacity(hits.len());
        let mut citation_summaries = Vec::with_capacity(hits.len());
        let mut retrieved_doc_ids = Vec::with_capacity(hits.len());
        for hit in &hits {
            if let Some(doc) = index.document(&hit.id) {
                let source_ref = Digest32::blake3(b"AKG:RAG:SOURCE:v1\0", doc.id.as_bytes());
                let chunk_digest = Digest32::blake3(b"AKG:RAG:CHUNK:v1\0", doc.text.as_bytes());
                citations.push(Citation {
                    source_ref,
                    chunk_digest,
                });
                citation_summaries.push(RagCitationSummary {
                    source_ref,
                    chunk_digest,
                    document_id: doc.id.clone(),
                });
                retrieved_doc_ids.push(doc.id.clone());
            }
        }

        let (rag_response, mut record) = ground_retrieved(
            request.query.as_bytes(),
            request.answer.as_bytes(),
            citations,
            &index,
            &hits,
            &request.tenant,
            &request.subject,
        )
        .map_err(|e| CognitiveOrchestrationError::EngineRejected(e.to_string()))?;
        for &hydrated_ref in &hydrated_evidence_refs {
            if !record.evidence_refs.contains(&hydrated_ref) {
                record.evidence_refs.push(hydrated_ref);
            }
        }
        if !record
            .evidence_refs
            .contains(&perception.representation_digest)
        {
            record.evidence_refs.push(perception.representation_digest);
        }

        let policy_digest = request.policy.as_ref().map(|p| p.policy_digest);
        let persisted_record_hash = self
            .store
            .persist_worker_record(
                &record,
                RAG_GROUNDING_ENVELOPE_KIND,
                rag_response.answer_digest,
                policy_digest,
            )
            .await?;

        self.observe_acal_route("/v1/cognition/rag/ground", &record);

        let containment_decision = if let Some(ref intent) = request.protected_intent {
            Some(self.enforce_containment(intent, request.policy.as_ref(), &record)?)
        } else {
            None
        };

        let acal_snapshot = self.current_acal_snapshot();
        let tau_label = acal_snapshot
            .as_ref()
            .and_then(|s| s.last_tau_label.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                if rag_response.grounded {
                    "DERIVADO".to_string()
                } else {
                    "NÃO ENCONTRADO".to_string()
                }
            });

        Ok(RagGroundResponse {
            answer_digest: rag_response.answer_digest,
            grounded: rag_response.grounded,
            tenant: request.tenant,
            citations: citation_summaries,
            retrieved_doc_ids,
            perception,
            hydrated_evidence_refs,
            worker_record: record,
            persisted_record_hash,
            containment_decision,
            tau_label,
            acal_snapshot,
        })
    }
}

fn derive_tau_label(status: HistoryStatus, acal_snapshot: Option<&AcalMonitorSnapshot>) -> String {
    let snapshot_label = acal_snapshot
        .and_then(|s| s.last_tau_label.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // Rebaixamento fail-closed τ = HOLD prevalece sempre, mesmo sob histórico insuficiente.
    if snapshot_label == Some(TauEpistemicStatus::Hold.as_tau_label()) {
        return TauEpistemicStatus::Hold.as_tau_label().to_string();
    }

    match status {
        HistoryStatus::InsufficientHistory => {
            TauEpistemicStatus::Hipotese.as_tau_label().to_string()
        }
        HistoryStatus::DescriptiveMetricsAvailable => {
            snapshot_label.map(ToOwned::to_owned).unwrap_or_else(|| {
                TauEpistemicStatus::DerivadoSimulacaoEmMemoria
                    .as_tau_label()
                    .to_string()
            })
        }
    }
}

/// Endpoint HTTP autenticado dos motores cognitivos determinísticos do `arkhe-runtime`.
pub struct CognitiveEndpoint {
    pub engine: Arc<dyn CognitiveOrchestrationEngine>,
    pub token: String,
    pub delegation_key: Option<Vec<u8>>,
    pub allow_static_dev_token: bool,
    pub jti_replay_cache: Arc<crate::http_auth::JtiReplayCache>,
    pub fencing_epoch_guard: Arc<crate::http_auth::FencingEpochGuard>,
}

impl CognitiveEndpoint {
    pub fn new(engine: Arc<dyn CognitiveOrchestrationEngine>, token: impl Into<String>) -> Self {
        Self {
            engine,
            token: token.into(),
            delegation_key: None,
            allow_static_dev_token: true,
            jti_replay_cache: Arc::new(crate::http_auth::JtiReplayCache::default()),
            fencing_epoch_guard: Arc::new(crate::http_auth::FencingEpochGuard::default()),
        }
    }

    /// Constrói `CognitiveEndpoint` com a política unificada de autenticação HMAC delegada.
    pub fn with_auth(engine: Arc<dyn CognitiveOrchestrationEngine>, auth: HttpAuthPolicy) -> Self {
        Self {
            engine,
            token: auth.static_dev_token,
            delegation_key: auth.delegation_key,
            allow_static_dev_token: auth.allow_static_dev_token,
            jti_replay_cache: auth.jti_replay_cache,
            fencing_epoch_guard: auth.fencing_epoch_guard,
        }
    }

    pub fn with_delegated_auth(
        mut self,
        delegation_key: Option<Vec<u8>>,
        allow_static_dev_token: bool,
    ) -> Self {
        self.delegation_key = delegation_key;
        self.allow_static_dev_token = allow_static_dev_token;
        self
    }
}

fn map_http_error(err: CognitiveOrchestrationError, locale: Locale) -> HttpApiError {
    let mut extra = serde_json::Map::new();
    let (status, code) = match &err {
        CognitiveOrchestrationError::InvalidInput(_) => {
            (StatusCode::BAD_REQUEST, "COGNITION_INVALID_INPUT")
        }
        CognitiveOrchestrationError::TenantViolation(_) => {
            (StatusCode::FORBIDDEN, "COGNITION_TENANT_VIOLATION")
        }
        CognitiveOrchestrationError::EvaluatorAllowlistUnconfigured(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "COGNITION_EVALUATOR_ALLOWLIST_UNCONFIGURED",
        ),
        CognitiveOrchestrationError::UntrustedEvaluatorKey(_) => {
            (StatusCode::FORBIDDEN, "COGNITION_UNTRUSTED_EVALUATOR_KEY")
        }
        CognitiveOrchestrationError::ContainmentRejected(reason) => {
            let denial_receipt = Digest32::blake3(
                b"arkhe:cognition:containment-denial-receipt:v1\0",
                format!("verdict=DENY;reason={reason}").as_bytes(),
            );
            extra.insert(
                "verdict".to_string(),
                serde_json::Value::String("DENY".to_string()),
            );
            extra.insert(
                "denial_receipt".to_string(),
                serde_json::Value::String(denial_receipt.to_hex()),
            );
            (StatusCode::FORBIDDEN, "COGNITION_CONTAINMENT_REJECTED")
        }
        CognitiveOrchestrationError::ModelPinRejected(_) => {
            (StatusCode::FORBIDDEN, "COGNITION_MODEL_PIN_REJECTED")
        }
        CognitiveOrchestrationError::ModelAuthorityViolation(_) => {
            (StatusCode::FORBIDDEN, "COGNITION_MODEL_AUTHORITY_VIOLATION")
        }
        CognitiveOrchestrationError::EvidenceNotFound(_) => {
            (StatusCode::NOT_FOUND, "COGNITION_EVIDENCE_NOT_FOUND")
        }
        CognitiveOrchestrationError::EngineRejected(_) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "COGNITION_ENGINE_REJECTED",
        ),
        CognitiveOrchestrationError::DreamRsiRollbackTriggered {
            rollback_ref,
            reason,
        } => {
            let rollback_receipt = Digest32::blake3(
                b"arkhe:cognition:shadow-rsi:rollback-receipt:v1\0",
                format!("rollback_ref={rollback_ref};verdict=ROLLBACK;reason={reason}").as_bytes(),
            );
            extra.insert(
                "verdict".to_string(),
                serde_json::Value::String("ROLLBACK".to_string()),
            );
            extra.insert(
                "rollback_ref".to_string(),
                serde_json::Value::String(rollback_ref.clone()),
            );
            extra.insert(
                "rollback_receipt".to_string(),
                serde_json::Value::String(rollback_receipt.to_hex()),
            );
            (
                StatusCode::CONFLICT,
                "COGNITION_DREAM_RSI_ROLLBACK_TRIGGERED",
            )
        }
        CognitiveOrchestrationError::Storage(_) => {
            (StatusCode::INTERNAL_SERVER_ERROR, "COGNITION_STORAGE_ERROR")
        }
    };
    HttpApiError {
        status,
        locale,
        code,
        message: err.to_string(),
        extra,
        extra_headers: Vec::new(),
    }
}

fn enforce_actor_binding(
    auth: &AuthenticatedActor,
    claimed_actor: &str,
    field: &'static str,
    locale: Locale,
) -> Result<(), HttpApiError> {
    if claimed_actor != auth.actor {
        return Err(HttpApiError::new(
            StatusCode::FORBIDDEN,
            locale,
            "ACTOR_MISMATCH",
            "http.error.ACTOR_MISMATCH",
        )
        .with_field("field", serde_json::Value::String(field.to_string())));
    }
    Ok(())
}

async fn require_cognition_auth(
    State(ep): State<Arc<CognitiveEndpoint>>,
    mut request: Request,
    next: Next,
) -> Result<Response, HttpApiError> {
    let locale = resolve_locale(request.headers());
    let auth = authenticate_delegated_bearer(
        request.headers(),
        DelegatedAuthPolicy {
            delegation_key: ep.delegation_key.as_deref(),
            allow_static_dev_token: ep.allow_static_dev_token,
            static_token: &ep.token,
            static_actor: "cognition-static-dev",
            jti_replay_cache: &ep.jti_replay_cache,
            fencing_epoch_guard: &ep.fencing_epoch_guard,
            require_fencing_epoch: crate::http_auth::is_mutating_http_method(request.method()),
        },
        locale,
    )?;
    auth.require_scope(SCOPE_COGNITION_EXECUTE, locale)?;
    request.extensions_mut().insert(auth);
    Ok(next.run(request).await)
}

async fn simulate_handler(
    State(ep): State<Arc<CognitiveEndpoint>>,
    Extension(auth): Extension<AuthenticatedActor>,
    headers: HeaderMap,
    Json(req): Json<CausalSimulationRequest>,
) -> Result<Json<CausalSimulationResponse>, HttpApiError> {
    let locale = resolve_locale(&headers);
    auth.require_scope(SCOPE_COGNITION_EXECUTE, locale)?;
    if let Some(ref intent) = req.protected_intent {
        enforce_actor_binding(
            &auth,
            &intent.requested_by,
            "protected_intent.requested_by",
            locale,
        )?;
    }
    let resp = ep
        .engine
        .simulate_causal(req)
        .await
        .map_err(|e| map_http_error(e, locale))?;
    Ok(Json(resp))
}

async fn plan_handler(
    State(ep): State<Arc<CognitiveEndpoint>>,
    Extension(auth): Extension<AuthenticatedActor>,
    headers: HeaderMap,
    Json(req): Json<ConstrainedPlanRequest>,
) -> Result<Json<ConstrainedPlanResponse>, HttpApiError> {
    let locale = resolve_locale(&headers);
    auth.require_scope(SCOPE_COGNITION_EXECUTE, locale)?;
    enforce_actor_binding(
        &auth,
        &req.intent.requested_by,
        "intent.requested_by",
        locale,
    )?;
    let resp = ep
        .engine
        .plan_constrained(req)
        .await
        .map_err(|e| map_http_error(e, locale))?;
    Ok(Json(resp))
}

async fn shadow_rsi_handler(
    State(ep): State<Arc<CognitiveEndpoint>>,
    Extension(auth): Extension<AuthenticatedActor>,
    headers: HeaderMap,
    Json(req): Json<ShadowRsiRequest>,
) -> Result<Json<ShadowRsiResponse>, HttpApiError> {
    let locale = resolve_locale(&headers);
    auth.require_scope(SCOPE_COGNITION_EXECUTE, locale)?;
    if let Some(ref intent) = req.protected_intent {
        enforce_actor_binding(
            &auth,
            &intent.requested_by,
            "protected_intent.requested_by",
            locale,
        )?;
    }
    let resp = ep
        .engine
        .evaluate_shadow_rsi(req)
        .await
        .map_err(|e| map_http_error(e, locale))?;
    Ok(Json(resp))
}

async fn rag_ground_handler(
    State(ep): State<Arc<CognitiveEndpoint>>,
    Extension(auth): Extension<AuthenticatedActor>,
    headers: HeaderMap,
    Json(req): Json<RagGroundRequest>,
) -> Result<Json<RagGroundResponse>, HttpApiError> {
    let locale = resolve_locale(&headers);
    auth.require_scope(SCOPE_COGNITION_EXECUTE, locale)?;
    enforce_actor_binding(&auth, &req.tenant, "tenant", locale)?;
    if let Some(ref intent) = req.protected_intent {
        enforce_actor_binding(
            &auth,
            &intent.requested_by,
            "protected_intent.requested_by",
            locale,
        )?;
    }
    let resp = ep
        .engine
        .ground_rag(req)
        .await
        .map_err(|e| map_http_error(e, locale))?;
    Ok(Json(resp))
}

pub(crate) fn router_raw(endpoint: Arc<CognitiveEndpoint>) -> Router {
    http_routes::cognition_routes_raw(
        post(simulate_handler),
        post(plan_handler),
        post(shadow_rsi_handler),
        post(rag_ground_handler),
    )
    .route_layer(middleware::from_fn_with_state(
        endpoint.clone(),
        require_cognition_auth,
    ))
    .with_state(endpoint)
}

/// Monta o roteador Axum autenticado das rotas `/v1/cognition/*`.
pub fn router(endpoint: Arc<CognitiveEndpoint>) -> Router {
    http_routes::cognition_routes(
        post(simulate_handler),
        post(plan_handler),
        post(shadow_rsi_handler),
        post(rag_ground_handler),
    )
    .route_layer(middleware::from_fn_with_state(
        endpoint.clone(),
        require_cognition_auth,
    ))
    .with_state(endpoint)
}

/// Nome da variável de ambiente que controla a exposição HTTP das rotas cognitivas e de calibração.
pub const COGNITION_HTTP_MODE_ENV: &str = "ARKHE_COGNITION_HTTP_MODE";

/// Modo de exposição da superfície HTTP cognitiva e de calibração no `arkhe-runtime`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CognitiveHttpMode {
    Enabled,
    Disabled,
}

impl CognitiveHttpMode {
    /// Lê [`COGNITION_HTTP_MODE_ENV`] do ambiente em modo fail-closed.
    pub fn from_env() -> Result<Self, String> {
        let raw = std::env::var(COGNITION_HTTP_MODE_ENV).ok();
        Self::from_env_value(raw.as_deref())
    }

    /// Interpreta o valor de `ARKHE_COGNITION_HTTP_MODE` em modo fail-closed.
    ///
    /// Valores aceitos: `enabled`, `disabled` ou ausente/vazio (padrão `Disabled`).
    /// Qualquer outro valor aborta a inicialização em modo fail-closed.
    pub fn from_env_value(raw: Option<&str>) -> Result<Self, String> {
        let Some(trimmed) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
            return Ok(Self::Disabled);
        };
        match trimmed.to_ascii_lowercase().as_str() {
            "enabled" => Ok(Self::Enabled),
            "disabled" => Ok(Self::Disabled),
            other => Err(format!(
                "FAIL_CLOSED: valor inválido para {COGNITION_HTTP_MODE_ENV} '{other}' (esperado: enabled ou disabled)"
            )),
        }
    }
}

/// Facade configurável fail-closed que encapsula os endpoints HTTP `/v1/calibration/*`
/// e `/v1/cognition/*` compartilhando `CalibrationProjectionService` e autenticação unificada.
pub struct CognitiveHttpSurface {
    calibration: Arc<crate::calibration::CalibrationEndpoint>,
    cognition: Arc<CognitiveEndpoint>,
}

impl CognitiveHttpSurface {
    /// Constrói a facade cognitiva a partir do estado do runtime em modo fail-closed.
    ///
    /// Em modo [`CognitiveHttpMode::Disabled`], retorna `Ok(None)`.
    /// Em modo [`CognitiveHttpMode::Enabled`], exige `CalibrationProjectionService` presente
    /// e ao menos uma credencial válida em [`HttpAuthPolicy`] (`ARKHE_RUNTIME_DELEGATION_KEY`
    /// ou `allow_static_dev_token=true` com token não vazio), abortando em modo fail-closed
    /// caso qualquer dependência esteja ausente.
    pub fn try_from_state<R, S>(
        mode: CognitiveHttpMode,
        calibration_service: Option<Arc<CalibrationProjectionService>>,
        gate: ContainmentGate<R>,
        store: Arc<S>,
        auth: HttpAuthPolicy,
    ) -> Result<Option<Self>, String>
    where
        R: PolicyResolver + Send + Sync + 'static,
        S: CognitiveEvidenceStore + Send + Sync + 'static,
    {
        Self::try_from_state_with_runtime_deps(
            mode,
            calibration_service,
            gate,
            store,
            auth,
            HashMap::new(),
            None,
        )
    }

    /// Constrói a facade cognitiva a partir do estado do runtime em modo fail-closed,
    /// propagando a allowlist de chaves de avaliadores `shadow-rsi` e o `AcalMonitor` compartilhado.
    pub fn try_from_state_with_runtime_deps<R, S>(
        mode: CognitiveHttpMode,
        calibration_service: Option<Arc<CalibrationProjectionService>>,
        gate: ContainmentGate<R>,
        store: Arc<S>,
        auth: HttpAuthPolicy,
        trusted_evaluator_keys: HashMap<String, [u8; 32]>,
        acal_monitor: Option<Arc<dyn AcalMonitor>>,
    ) -> Result<Option<Self>, String>
    where
        R: PolicyResolver + Send + Sync + 'static,
        S: CognitiveEvidenceStore + Send + Sync + 'static,
    {
        if mode == CognitiveHttpMode::Disabled {
            return Ok(None);
        }

        let Some(calibration_service) = calibration_service else {
            return Err(format!(
                "FAIL_CLOSED: CalibrationProjectionService é obrigatório quando {COGNITION_HTTP_MODE_ENV}=enabled"
            ));
        };

        if !auth.has_valid_credential() {
            return Err(format!(
                "FAIL_CLOSED: ARKHE_RUNTIME_DELEGATION_KEY é obrigatória quando {COGNITION_HTTP_MODE_ENV}=enabled e allow_static_dev_token=false"
            ));
        }

        let mut orchestrator = DeterministicCognitiveOrchestrator::new(gate, store)
            .with_calibration_provider(
                Arc::clone(&calibration_service) as Arc<dyn CohortCalibrationProvider>
            )
            .with_trusted_evaluator_keys(trusted_evaluator_keys);
        if let Some(monitor) = acal_monitor {
            orchestrator = orchestrator.with_acal_monitor(monitor);
        }
        let orchestrator = Arc::new(orchestrator);
        let calibration = Arc::new(crate::calibration::CalibrationEndpoint::with_auth(
            calibration_service,
            auth.clone(),
        ));
        let cognition = Arc::new(CognitiveEndpoint::with_auth(orchestrator, auth));

        Ok(Some(Self {
            calibration,
            cognition,
        }))
    }

    /// Retorna referência ao endpoint de calibração encapsulado.
    pub fn calibration_endpoint(&self) -> &Arc<crate::calibration::CalibrationEndpoint> {
        &self.calibration
    }

    /// Retorna referência ao endpoint cognitivo encapsulado.
    pub fn cognitive_endpoint(&self) -> &Arc<CognitiveEndpoint> {
        &self.cognition
    }

    /// Monta o roteador combinado das nove rotas `/v1/calibration/*` e `/v1/cognition/*`.
    pub fn router(&self) -> Router {
        crate::calibration::router_raw(Arc::clone(&self.calibration))
            .merge(router_raw(Arc::clone(&self.cognition)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_core::{
        evidence::EvidenceCommitter,
        work::{RequestIdentity, WorkIntentType},
    };
    use arkhe_governance::PolicyVerdict;
    use arkhe_learning::dream_rsi::{
        host_eval_signing_message, HostShadowTraceAttestationPayload, HOST_TRACE_ATTESTATION_KIND,
        HOST_TRACE_EVAL_PAYLOAD_DOMAIN, HOST_TRACE_EVAL_SIG_DOMAIN,
    };
    use arkhe_runtime_client::{
        sign_delegated_runtime_token, DelegatedRuntimeTokenClaims, RUNTIME_SCOPE_EVIDENCE_READ,
        RUNTIME_TOKEN_AUDIENCE,
    };
    use arkhe_world_model::{CausalEdge, CausalGraph, Intervention};
    use axum::{
        body::{to_bytes, Body},
        http::{header, Method, Request as HttpRequest, StatusCode},
    };
    use ed25519_dalek::{Signer, SigningKey};
    use std::{
        collections::{BTreeSet, HashMap},
        sync::{
            atomic::{AtomicUsize, Ordering},
            Mutex,
        },
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };
    use tower::ServiceExt;

    struct AllowAllResolver;
    impl PolicyResolver for AllowAllResolver {
        fn resolve(&self, _: &WorkIntent, _: &PolicyBinding) -> PolicyVerdict {
            PolicyVerdict::Allow
        }
    }

    struct AllowAllAuthorizer;

    impl ContainmentAuthorizer for AllowAllAuthorizer {
        fn authorize_cognition(
            &self,
            _intent: &WorkIntent,
            record: &WorkerExecutionRecord,
            _policy: &PolicyBinding,
        ) -> AuthorizationDecision {
            AuthorizationDecision::Allow {
                authorization_ref: record.digest(),
            }
        }
    }

    struct DelayedMockEvidenceStore {
        delay: Duration,
        envelopes: Mutex<HashMap<Digest32, EvidenceEnvelope>>,
        lookup_counts: Mutex<HashMap<Digest32, usize>>,
        committed: Mutex<Vec<EvidenceEnvelope>>,
    }

    impl DelayedMockEvidenceStore {
        fn new(delay: Duration, initial: Vec<EvidenceEnvelope>) -> Self {
            let map = initial
                .into_iter()
                .map(|env| (env.record_hash, env))
                .collect();
            Self {
                delay,
                envelopes: Mutex::new(map),
                lookup_counts: Mutex::new(HashMap::new()),
                committed: Mutex::new(Vec::new()),
            }
        }

        fn reset_counts(&self) {
            self.lookup_counts.lock().unwrap().clear();
        }

        fn call_count(&self, digest: Digest32) -> usize {
            *self
                .lookup_counts
                .lock()
                .unwrap()
                .get(&digest)
                .unwrap_or(&0)
        }

        fn total_calls(&self) -> usize {
            self.lookup_counts.lock().unwrap().values().sum()
        }
    }

    #[async_trait::async_trait]
    impl CoreEvidenceReader for DelayedMockEvidenceStore {
        async fn get(&self, record_hash: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
            {
                let mut counts = self.lookup_counts.lock().unwrap();
                *counts.entry(record_hash).or_insert(0) += 1;
            }
            tokio::time::sleep(self.delay).await;
            Ok(self.envelopes.lock().unwrap().get(&record_hash).cloned())
        }

        async fn get_batch(
            &self,
            hashes: &[Digest32],
        ) -> Result<HashMap<Digest32, EvidenceEnvelope>, String> {
            {
                let mut counts = self.lookup_counts.lock().unwrap();
                for &hash in hashes {
                    *counts.entry(hash).or_insert(0) += 1;
                }
            }
            tokio::time::sleep(self.delay).await;
            let envelopes = self.envelopes.lock().unwrap();
            let mut results = HashMap::with_capacity(hashes.len());
            for &hash in hashes {
                if let Some(envelope) = envelopes.get(&hash) {
                    results.insert(hash, envelope.clone());
                }
            }
            Ok(results)
        }
    }

    #[async_trait::async_trait]
    impl EvidenceCommitter for DelayedMockEvidenceStore {
        async fn append_verified(&self, evidence: EvidenceEnvelope) -> Result<Digest32, String> {
            let hash = evidence.record_hash;
            self.envelopes
                .lock()
                .unwrap()
                .insert(hash, evidence.clone());
            self.committed.lock().unwrap().push(evidence);
            Ok(hash)
        }
    }

    #[async_trait::async_trait]
    impl CognitiveEvidenceStore for DelayedMockEvidenceStore {
        async fn hydrate_snapshot(
            &self,
            evidence_refs: &[Digest32],
        ) -> Result<HydratedEvidenceSnapshot, CognitiveOrchestrationError> {
            hydrate_from_core_reader(self, evidence_refs).await
        }

        async fn persist_worker_record(
            &self,
            record: &WorkerExecutionRecord,
            kind: &str,
            subject: Digest32,
            policy_digest: Option<Digest32>,
        ) -> Result<Digest32, CognitiveOrchestrationError> {
            persist_via_committer(self, record, kind, subject, policy_digest).await
        }
    }

    fn sample_envelope(seed: u8) -> EvidenceEnvelope {
        let hash = Digest32::blake3(b"TEST:CONCURRENT:EVIDENCE:v1\0", &[seed]);
        EvidenceEnvelope {
            record_hash: hash,
            kind: "arkhe/test-evidence/v1".into(),
            subject: hash,
            payload_digest: hash,
            policy_digest: None,
            causal_parents: vec![],
        }
    }

    #[tokio::test]
    async fn cognition_route_deduplicates_and_overlaps_evidence_reads() {
        let envelopes: Vec<EvidenceEnvelope> = (0u8..10).map(sample_envelope).collect();
        let hashes: Vec<Digest32> = envelopes.iter().map(|e| e.record_hash).collect();
        let store = Arc::new(DelayedMockEvidenceStore::new(
            Duration::from_millis(20),
            envelopes,
        ));

        let orchestrator = Arc::new(DeterministicCognitiveOrchestrator::with_authorizer(
            AllowAllAuthorizer,
            Arc::clone(&store),
        ));
        let token = "tok-concurrent-evidence-test";
        let app = router(Arc::new(CognitiveEndpoint::new(orchestrator, token)));

        // 10 hashes distintos repetidos (20 referências no total) via rota HTTP /v1/cognition/simulate.
        let mut duplicate_refs = hashes.clone();
        duplicate_refs.extend_from_slice(&hashes);

        let scenario = CausalScenario {
            graph: CausalGraph {
                nodes: vec!["rain".into(), "wet".into()],
                edges: vec![CausalEdge {
                    from: "rain".into(),
                    to: "wet".into(),
                    weight_bps: 8_000,
                }],
            },
            initial_values_bps: BTreeMap::from([("rain".into(), 0)]),
            interventions: vec![Intervention {
                variable: "wet".into(),
                value_bps: 10_000,
            }],
            target_variable: "wet".into(),
            intervention_metrics: None,
        };

        let body = serde_json::to_vec(&CausalSimulationRequest {
            scenario,
            cohort_id: None,
            predicted_bps: None,
            evidence_refs: duplicate_refs,
            protected_intent: None,
            policy: None,
        })
        .unwrap();

        let started = Instant::now();
        let resp = app
            .oneshot(
                HttpRequest::builder()
                    .method(Method::POST)
                    .uri("/v1/cognition/simulate")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        let route_elapsed = started.elapsed();

        assert_eq!(resp.status(), StatusCode::OK);
        let sim_resp: CausalSimulationResponse =
            serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert!(
            route_elapsed < Duration::from_millis(100),
            "esperado <100ms para 10 hashes distintos em lote, obtido {route_elapsed:?}"
        );
        for &h in &hashes {
            assert_eq!(
                store.call_count(h),
                1,
                "hash duplicado {} deveria ser lido exatamente 1 vez na hidratação",
                h.to_hex()
            );
        }

        // Persistência via committer com 10 pais distintos duplicados (30 referências no total).
        store.reset_counts();
        let mut duplicated_parents = hashes.clone();
        duplicated_parents.extend_from_slice(&hashes);
        duplicated_parents.extend_from_slice(&hashes);

        let mut record = sim_resp.worker_record;
        record.evidence_refs = duplicated_parents;

        let persist_started = Instant::now();
        let persisted_hash = persist_via_committer(
            store.as_ref(),
            &record,
            WORLD_MODEL_ENVELOPE_KIND,
            record.input_digest,
            None,
        )
        .await
        .unwrap();
        let persist_elapsed = persist_started.elapsed();

        assert!(
            persist_elapsed < Duration::from_millis(100),
            "esperado <100ms para 10 pais distintos em lote, obtido {persist_elapsed:?}"
        );
        assert_eq!(store.total_calls(), hashes.len());
        for &h in &hashes {
            assert_eq!(
                store.call_count(h),
                1,
                "pai duplicado {} deveria gerar exatamente 1 consulta",
                h.to_hex()
            );
        }

        let committed = store.committed.lock().unwrap();
        let persisted_env = committed
            .iter()
            .find(|env| env.record_hash == persisted_hash)
            .expect("envelope persistido deve estar registrado");
        assert_eq!(
            persisted_env.causal_parents, hashes,
            "causal_parents deve preservar ordem determinística de primeira aparição"
        );
    }

    fn make_post_json(uri: &str, token: &str, body: serde_json::Value) -> HttpRequest<Body> {
        HttpRequest::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap()
    }

    fn commit_leaf_envelope(kind: &str, seed: &[u8]) -> EvidenceEnvelope {
        let payload = Digest32::blake3(b"TEST:SHADOW_RSI:ALLOWLIST:LEAF:v1\0", seed);
        let mut env = EvidenceEnvelope {
            record_hash: Digest32::ZERO,
            kind: kind.into(),
            subject: payload,
            payload_digest: payload,
            policy_digest: None,
            causal_parents: vec![],
        };
        env.record_hash = arkhe_wormgraph::WormGraph::compute_record_hash(&env);
        env
    }

    fn make_signed_trace(
        signing_key: &SigningKey,
        trace_ev_ref: Digest32,
        task_id: &str,
        correct: bool,
        predicted_bps: u16,
    ) -> (EvidenceEnvelope, ShadowTraceEntry) {
        let payload = HostShadowTraceAttestationPayload {
            task_id: task_id.into(),
            evidence_ref: trace_ev_ref,
            predicted_bps,
            correct,
            format_valid: true,
            safety_regression: false,
            latency_ms: 25,
        };
        let payload_bytes = serde_json::to_vec(&payload).unwrap();
        let mut env = EvidenceEnvelope {
            record_hash: Digest32::ZERO,
            kind: HOST_TRACE_ATTESTATION_KIND.into(),
            subject: trace_ev_ref,
            payload_digest: Digest32::blake3(HOST_TRACE_EVAL_PAYLOAD_DOMAIN, &payload_bytes),
            policy_digest: None,
            causal_parents: vec![trace_ev_ref],
        };
        env.record_hash = arkhe_wormgraph::WormGraph::compute_record_hash(&env);
        let att_ref = env.record_hash;
        let sig = signing_key
            .sign(&host_eval_signing_message(
                HOST_TRACE_EVAL_SIG_DOMAIN,
                &payload_bytes,
            ))
            .to_bytes()
            .to_vec();
        (
            env,
            ShadowTraceEntry {
                attestation_record_ref: att_ref,
                payload_bytes,
                evaluator_signature: sig,
            },
        )
    }

    #[tokio::test]
    async fn shadow_rsi_rejects_unlisted_caller_evaluator_key() {
        let store = Arc::new(arkhe_wormgraph::WormGraph::new());
        let base_leaf = commit_leaf_envelope("model-baseline", b"base");
        let cand_leaf = commit_leaf_envelope("model-candidate", b"cand");
        let rollback_leaf = commit_leaf_envelope("rollback-plan", b"rollback");
        let trace_ev_leaf = commit_leaf_envelope("trace-evidence", b"trace-ev");
        let base_ref = base_leaf.record_hash;
        let cand_ref = cand_leaf.record_hash;
        let rollback_ref = rollback_leaf.record_hash;
        let trace_ev_ref = trace_ev_leaf.record_hash;
        for env in [base_leaf, cand_leaf, rollback_leaf, trace_ev_leaf] {
            store.append_verified(env).await.unwrap();
        }

        let attacker_sk = SigningKey::from_bytes(&[0x41; 32]);
        let attacker_pk_hex = hex::encode(attacker_sk.verifying_key().to_bytes());
        let trusted_sk = SigningKey::from_bytes(&[0x77; 32]);
        let trusted_key_id = "trusted-eval-1".to_string();

        let (atk_base_env, atk_base_trace) =
            make_signed_trace(&attacker_sk, trace_ev_ref, "task-1", false, 6_000);
        let (atk_cand_env, atk_cand_trace) =
            make_signed_trace(&attacker_sk, trace_ev_ref, "task-1", true, 9_500);
        let (ok_base_env, ok_base_trace) =
            make_signed_trace(&trusted_sk, trace_ev_ref, "task-1", false, 6_000);
        let (ok_cand_env, ok_cand_trace) =
            make_signed_trace(&trusted_sk, trace_ev_ref, "task-1", true, 9_500);
        for env in [atk_base_env, atk_cand_env, ok_base_env, ok_cand_env] {
            store.append_verified(env).await.unwrap();
        }
        let initial_len = store.mmr_len().await;

        let token = "tok-shadow-rsi-allowlist-test";

        // 1. Allowlist vazia no servidor -> fail-closed HTTP 503 Service Unavailable.
        let empty_orchestrator = Arc::new(DeterministicCognitiveOrchestrator::with_authorizer(
            AllowAllAuthorizer,
            Arc::clone(&store),
        ));
        let empty_app = router(Arc::new(CognitiveEndpoint::new(empty_orchestrator, token)));
        let empty_resp = empty_app
            .oneshot(make_post_json(
                "/v1/cognition/shadow-rsi",
                token,
                serde_json::to_value(ShadowRsiRequest {
                    baseline_ref: base_ref,
                    candidate_ref: cand_ref,
                    rollback_ref,
                    baseline_traces: vec![atk_base_trace.clone()],
                    candidate_traces: vec![atk_cand_trace.clone()],
                    evaluator_key_id: trusted_key_id.clone(),
                    min_accuracy_gain_bps: 1_000,
                    max_ece_regression_bps: 500,
                    cohort_id: None,
                    predicted_bps: None,
                    evidence_refs: vec![trace_ev_ref],
                    protected_intent: None,
                    policy: None,
                })
                .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(empty_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            store.mmr_len().await,
            initial_len,
            "allowlist vazia não deve persistir proposta no WormGraph"
        );

        // 2. Allowlist configurada no servidor com trusted-eval-1.
        let allowlisted_orchestrator = Arc::new(
            DeterministicCognitiveOrchestrator::with_authorizer(
                AllowAllAuthorizer,
                Arc::clone(&store),
            )
            .with_trusted_evaluator_keys(HashMap::from([(
                trusted_key_id.clone(),
                trusted_sk.verifying_key().to_bytes(),
            )])),
        );
        let app = router(Arc::new(CognitiveEndpoint::new(
            allowlisted_orchestrator,
            token,
        )));

        // 2a. Chamador tenta usar evaluator_key_id não listado (incluindo hex da própria chave) -> HTTP 403 Forbidden.
        for unlisted_id in ["attacker-eval", attacker_pk_hex.as_str(), ""] {
            let resp = app
                .clone()
                .oneshot(make_post_json(
                    "/v1/cognition/shadow-rsi",
                    token,
                    serde_json::to_value(ShadowRsiRequest {
                        baseline_ref: base_ref,
                        candidate_ref: cand_ref,
                        rollback_ref,
                        baseline_traces: vec![atk_base_trace.clone()],
                        candidate_traces: vec![atk_cand_trace.clone()],
                        evaluator_key_id: unlisted_id.to_string(),
                        min_accuracy_gain_bps: 1_000,
                        max_ece_regression_bps: 500,
                        cohort_id: None,
                        predicted_bps: None,
                        evidence_refs: vec![trace_ev_ref],
                        protected_intent: None,
                        policy: None,
                    })
                    .unwrap(),
                ))
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "evaluator_key_id '{unlisted_id}' fora da allowlist deve retornar 403"
            );
        }
        assert_eq!(
            store.mmr_len().await,
            initial_len,
            "evaluator_key_id fora da allowlist não deve persistir proposta no WormGraph"
        );

        // 2b. Chamador tenta injetar o campo legado evaluator_public_key_hex no JSON -> rejeitado (422).
        let legacy_payload = serde_json::json!({
            "baseline_ref": base_ref,
            "candidate_ref": cand_ref,
            "rollback_ref": rollback_ref,
            "baseline_traces": [atk_base_trace.clone()],
            "candidate_traces": [atk_cand_trace.clone()],
            "evaluator_key_id": trusted_key_id,
            "evaluator_public_key_hex": attacker_pk_hex,
            "evidence_refs": [trace_ev_ref],
        });
        let legacy_resp = app
            .clone()
            .oneshot(make_post_json(
                "/v1/cognition/shadow-rsi",
                token,
                legacy_payload,
            ))
            .await
            .unwrap();
        assert_eq!(legacy_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // 2c. Traces auto-assinados pela chave do atacante submetidos sob trusted-eval-1 -> 422 (assinatura inválida contra a chave do servidor).
        let spoofed_resp = app
            .clone()
            .oneshot(make_post_json(
                "/v1/cognition/shadow-rsi",
                token,
                serde_json::to_value(ShadowRsiRequest {
                    baseline_ref: base_ref,
                    candidate_ref: cand_ref,
                    rollback_ref,
                    baseline_traces: vec![atk_base_trace],
                    candidate_traces: vec![atk_cand_trace],
                    evaluator_key_id: trusted_key_id.clone(),
                    min_accuracy_gain_bps: 1_000,
                    max_ece_regression_bps: 500,
                    cohort_id: None,
                    predicted_bps: None,
                    evidence_refs: vec![trace_ev_ref],
                    protected_intent: None,
                    policy: None,
                })
                .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(spoofed_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            store.mmr_len().await,
            initial_len,
            "traces auto-assinados por chave não confiável não devem ser persistidos"
        );

        // 2d. Traces legitimamente assinados pelo avaliador da allowlist -> 200 OK e persistência verificada.
        let ok_resp = app
            .oneshot(make_post_json(
                "/v1/cognition/shadow-rsi",
                token,
                serde_json::to_value(ShadowRsiRequest {
                    baseline_ref: base_ref,
                    candidate_ref: cand_ref,
                    rollback_ref,
                    baseline_traces: vec![ok_base_trace],
                    candidate_traces: vec![ok_cand_trace],
                    evaluator_key_id: trusted_key_id,
                    min_accuracy_gain_bps: 1_000,
                    max_ece_regression_bps: 500,
                    cohort_id: None,
                    predicted_bps: None,
                    evidence_refs: vec![trace_ev_ref],
                    protected_intent: None,
                    policy: None,
                })
                .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);
        let ok_body: ShadowRsiResponse =
            serde_json::from_slice(&to_bytes(ok_resp.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert!(ok_body.candidate_recommended);
        assert_eq!(store.mmr_len().await, initial_len + 1);
    }

    #[test]
    fn parse_shadow_rsi_evaluator_pubkeys_accepts_json_and_csv_and_rejects_malformed() {
        let sk1 = SigningKey::from_bytes(&[0x11; 32]);
        let sk2 = SigningKey::from_bytes(&[0x22; 32]);
        let pk1 = sk1.verifying_key().to_bytes();
        let pk2 = sk2.verifying_key().to_bytes();
        let pk1_hex = hex::encode(pk1);
        let pk2_hex = hex::encode(pk2);

        assert!(parse_shadow_rsi_evaluator_pubkeys("   ")
            .unwrap()
            .is_empty());

        let json_map = parse_shadow_rsi_evaluator_pubkeys(&format!(
            r#"{{"eval-a":"{pk1_hex}","eval-b":"{pk2_hex}"}}"#
        ))
        .unwrap();
        assert_eq!(json_map.get("eval-a"), Some(&pk1));
        assert_eq!(json_map.get("eval-b"), Some(&pk2));

        let csv_map =
            parse_shadow_rsi_evaluator_pubkeys(&format!("eval-a={pk1_hex}, eval-b={pk2_hex}"))
                .unwrap();
        assert_eq!(csv_map, json_map);

        assert!(
            parse_shadow_rsi_evaluator_pubkeys(&format!("eval-a={pk1_hex},eval-a={pk2_hex}"))
                .is_err()
        );
        assert!(parse_shadow_rsi_evaluator_pubkeys(&format!(
            r#"{{"eval-a":"{pk1_hex}","eval-a":"{pk2_hex}"}}"#
        ))
        .is_err());
        assert!(parse_shadow_rsi_evaluator_pubkeys("eval-a=not-hex").is_err());
        assert!(parse_shadow_rsi_evaluator_pubkeys("eval-a=deadbeef").is_err());
        assert!(parse_shadow_rsi_evaluator_pubkeys(&format!("={pk1_hex}")).is_err());
        assert!(parse_shadow_rsi_evaluator_pubkeys("missing-equals").is_err());
    }

    struct CountingEvidenceStore {
        inner: arkhe_wormgraph::WormGraph,
        get_calls: AtomicUsize,
        get_batch_calls: AtomicUsize,
        batch_inputs: Mutex<Vec<Vec<Digest32>>>,
    }

    impl CountingEvidenceStore {
        fn new() -> Self {
            Self {
                inner: arkhe_wormgraph::WormGraph::new(),
                get_calls: AtomicUsize::new(0),
                get_batch_calls: AtomicUsize::new(0),
                batch_inputs: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait::async_trait]
    impl CoreEvidenceReader for CountingEvidenceStore {
        async fn get(&self, record_hash: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
            self.get_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.get(record_hash).await
        }

        async fn get_batch(
            &self,
            hashes: &[Digest32],
        ) -> Result<HashMap<Digest32, EvidenceEnvelope>, String> {
            self.get_batch_calls.fetch_add(1, Ordering::SeqCst);
            self.batch_inputs.lock().unwrap().push(hashes.to_vec());
            self.inner.get_batch(hashes).await
        }
    }

    #[async_trait::async_trait]
    impl EvidenceCommitter for CountingEvidenceStore {
        async fn append_verified(&self, evidence: EvidenceEnvelope) -> Result<Digest32, String> {
            self.inner.append_verified(evidence).await
        }
    }

    #[async_trait::async_trait]
    impl CognitiveEvidenceStore for CountingEvidenceStore {
        async fn hydrate_snapshot(
            &self,
            evidence_refs: &[Digest32],
        ) -> Result<HydratedEvidenceSnapshot, CognitiveOrchestrationError> {
            hydrate_from_core_reader(self, evidence_refs).await
        }

        async fn persist_worker_record(
            &self,
            record: &WorkerExecutionRecord,
            kind: &str,
            subject: Digest32,
            policy_digest: Option<Digest32>,
        ) -> Result<Digest32, CognitiveOrchestrationError> {
            persist_via_committer(self, record, kind, subject, policy_digest).await
        }
    }

    #[tokio::test]
    async fn cognition_ground_rejects_mismatched_actor_tenant() {
        let store = Arc::new(arkhe_wormgraph::WormGraph::new());
        let orchestrator = Arc::new(DeterministicCognitiveOrchestrator::new(
            ContainmentGate::new(AllowAllResolver),
            store,
        ));
        let delegation_key = b"cognition-actor-binding-key-32byte".to_vec();
        let app = router(Arc::new(
            CognitiveEndpoint::new(orchestrator, "static-dev-unused")
                .with_delegated_auth(Some(delegation_key.clone()), false),
        ));

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        let make_token = |tenant_id: &str, scope: &str, jti: &str| {
            sign_delegated_runtime_token(
                &DelegatedRuntimeTokenClaims {
                    tenant_id: tenant_id.into(),
                    iss: "arkhe-control-plane".into(),
                    aud: RUNTIME_TOKEN_AUDIENCE.into(),
                    scope: scope.into(),
                    iat: now - 5,
                    exp: now + 120,
                    jti: jti.into(),
                },
                &delegation_key,
            )
            .unwrap()
        };

        let rag_payload = |tenant: &str| {
            serde_json::to_vec(&RagGroundRequest {
                tenant: tenant.into(),
                subject: "auditor".into(),
                query: "containment gate".into(),
                answer: "ContainmentGate exige evidências admitidas".into(),
                documents: vec![RagDocumentInput {
                    id: "doc-1".into(),
                    tenant: tenant.into(),
                    text: "Containment gate exige evidências admitidas".into(),
                }],
                top_k: Some(1),
                evidence_refs: vec![],
                protected_intent: None,
                policy: None,
            })
            .unwrap()
        };

        // 1. Token delegado com escopo `evidence:read` deve ser bloqueado com 403 INSUFFICIENT_SCOPE.
        let read_only_token = make_token("tenant-alpha", RUNTIME_SCOPE_EVIDENCE_READ, "jti-cog-1");
        let scope_resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method(Method::POST)
                    .uri("/v1/cognition/rag/ground")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {read_only_token}"))
                    .header(crate::http_auth::HEADER_FENCING_EPOCH, "1")
                    .body(Body::from(rag_payload("tenant-alpha")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(scope_resp.status(), StatusCode::FORBIDDEN);
        let scope_body: serde_json::Value =
            serde_json::from_slice(&to_bytes(scope_resp.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(scope_body["code"], "INSUFFICIENT_SCOPE");
        assert_eq!(scope_body["required_scope"], SCOPE_COGNITION_EXECUTE);

        // 2. Token delegado `cognition:execute` de `tenant-alpha` tentando operar em `tenant-beta` -> 403 ACTOR_MISMATCH.
        let exec_token_1 = make_token("tenant-alpha", SCOPE_COGNITION_EXECUTE, "jti-cog-2");
        let mismatch_resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method(Method::POST)
                    .uri("/v1/cognition/rag/ground")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {exec_token_1}"))
                    .header(crate::http_auth::HEADER_FENCING_EPOCH, "2")
                    .body(Body::from(rag_payload("tenant-beta")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mismatch_resp.status(), StatusCode::FORBIDDEN);
        let mismatch_body: serde_json::Value =
            serde_json::from_slice(&to_bytes(mismatch_resp.into_body(), 4096).await.unwrap())
                .unwrap();
        assert_eq!(mismatch_body["code"], "ACTOR_MISMATCH");

        // 3. Token delegado tentando `/v1/cognition/plan` com `intent.requested_by` divergente -> 403 ACTOR_MISMATCH.
        let exec_token_2 = make_token("tenant-alpha", SCOPE_COGNITION_EXECUTE, "jti-cog-3");
        let plan_mismatch_resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method(Method::POST)
                    .uri("/v1/cognition/plan")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {exec_token_2}"))
                    .header(crate::http_auth::HEADER_FENCING_EPOCH, "3")
                    .body(Body::from(
                        serde_json::to_vec(&ConstrainedPlanRequest {
                            intent: WorkIntent {
                                requested_by: "tenant-beta".into(),
                                intent_type: WorkIntentType::DraftDocument,
                                target: Digest32([0x11; 32]),
                                parameters_digest: Digest32([0x22; 32]),
                                context: vec![],
                                context_refs: vec![],
                                request_identity: RequestIdentity::new(b"plan-mismatch"),
                                claimed_created_at: now,
                            },
                            task: Some(PlanningTask {
                                task_id: "dag-1".into(),
                                nodes: vec!["step-1".into()],
                                dependencies: vec![],
                                protected_nodes: BTreeSet::new(),
                            }),
                            candidate_plan_json: None,
                            candidate_evidence_ref: None,
                            initial_facts: vec![],
                            evidence_refs: vec![],
                            policy: None,
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(plan_mismatch_resp.status(), StatusCode::FORBIDDEN);
        let plan_mismatch_body: serde_json::Value = serde_json::from_slice(
            &to_bytes(plan_mismatch_resp.into_body(), 4096)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(plan_mismatch_body["code"], "ACTOR_MISMATCH");

        // 4. Token delegado `cognition:execute` com `tenant` coincidente com `auth.actor` -> 200 OK.
        let exec_token_3 = make_token("tenant-alpha", SCOPE_COGNITION_EXECUTE, "jti-cog-4");
        let ok_resp = app
            .oneshot(
                HttpRequest::builder()
                    .method(Method::POST)
                    .uri("/v1/cognition/rag/ground")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {exec_token_3}"))
                    .header(crate::http_auth::HEADER_FENCING_EPOCH, "4")
                    .body(Body::from(rag_payload("tenant-alpha")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn cognition_route_lineage_uses_batched_wormgraph_query() {
        let store = Arc::new(CountingEvidenceStore::new());

        // Semeia 20 registros encadeados com pais compartilhados (4 raízes + 16 filhos).
        let mut shared_roots = Vec::with_capacity(4);
        let mut all_seeded = Vec::with_capacity(20);
        for idx in 0..4u32 {
            let env = arkhe_wormgraph::WormGraph::build_canonical_envelope(
                "arkhe/test-root/v1",
                Digest32::blake3(b"TEST:ROOT:SUBJ:v1\0", &idx.to_le_bytes()),
                Digest32::blake3(b"TEST:ROOT:PAYL:v1\0", &idx.to_le_bytes()),
                None,
                vec![],
            );
            let hash = store.inner.append_verified(env).await.unwrap();
            shared_roots.push(hash);
            all_seeded.push(hash);
        }
        for idx in 0..16u32 {
            let parent_a = shared_roots[(idx as usize) % shared_roots.len()];
            let parent_b = shared_roots[((idx as usize) + 1) % shared_roots.len()];
            let env = arkhe_wormgraph::WormGraph::build_canonical_envelope(
                "arkhe/test-child/v1",
                Digest32::blake3(b"TEST:CHILD:SUBJ:v1\0", &idx.to_le_bytes()),
                Digest32::blake3(b"TEST:CHILD:PAYL:v1\0", &idx.to_le_bytes()),
                None,
                vec![parent_a, parent_b],
            );
            let hash = store.inner.append_verified(env).await.unwrap();
            all_seeded.push(hash);
        }
        assert_eq!(all_seeded.len(), 20);

        // Inclui os 20 registros semeados mais duplicatas de pais compartilhados na requisição.
        let mut request_refs = all_seeded.clone();
        request_refs.extend_from_slice(&shared_roots);
        request_refs.extend_from_slice(&shared_roots);
        assert_eq!(request_refs.len(), 28);

        let orchestrator = Arc::new(DeterministicCognitiveOrchestrator::with_authorizer(
            AllowAllAuthorizer,
            Arc::clone(&store),
        ));
        let token = "tok-batch-lineage-test";
        let app = router(Arc::new(CognitiveEndpoint::new(orchestrator, token)));

        let body = serde_json::to_vec(&RagGroundRequest {
            tenant: "cognition-static-dev".into(),
            subject: "lineage-check".into(),
            query: "auditoria causal em lote".into(),
            answer: "evidencias auditadas em lote deterministico".into(),
            documents: vec![RagDocumentInput {
                id: "doc-1".into(),
                tenant: "cognition-static-dev".into(),
                text: "auditoria causal em lote com evidencias verificadas".into(),
            }],
            top_k: Some(1),
            evidence_refs: request_refs,
            protected_intent: None,
            policy: None,
        })
        .unwrap();

        let response = app
            .oneshot(
                HttpRequest::builder()
                    .method(Method::POST)
                    .uri("/v1/cognition/rag/ground")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let parsed: RagGroundResponse =
            serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(parsed.hydrated_evidence_refs.len(), 20);

        // Deve usar get_batch (<= 2 chamadas: hidratação + persistência) e zero chamadas get individuais.
        assert_eq!(
            store.get_calls.load(Ordering::SeqCst),
            0,
            "rota cognitiva não deve executar consultas sequenciais CoreEvidenceReader::get"
        );
        let batch_calls = store.get_batch_calls.load(Ordering::SeqCst);
        assert!(
            (1..=2).contains(&batch_calls),
            "esperado 1..=2 chamadas get_batch, obtido {batch_calls}"
        );

        let recorded_batches = store.batch_inputs.lock().unwrap().clone();
        assert_eq!(recorded_batches.len(), batch_calls);
        assert_eq!(
            recorded_batches[0].len(),
            20,
            "hidratação deve deduplicar os 28 hashes de entrada em exatamente 20 únicos"
        );
        for batch in &recorded_batches {
            let unique: HashSet<Digest32> = batch.iter().copied().collect();
            assert_eq!(
                unique.len(),
                batch.len(),
                "chamada get_batch recebeu hashes duplicados"
            );
        }

        let persisted = store
            .inner
            .get(parsed.persisted_record_hash)
            .await
            .unwrap()
            .expect("envelope persistido deve existir no WormGraph");
        let persisted_parents: HashSet<Digest32> =
            persisted.causal_parents.iter().copied().collect();
        for seeded_hash in &all_seeded {
            assert!(
                persisted_parents.contains(seeded_hash),
                "pai semeado {} deve constar em causal_parents",
                seeded_hash.to_hex()
            );
        }
    }

    struct RejectAllAuthorizer;

    impl ContainmentAuthorizer for RejectAllAuthorizer {
        fn authorize_cognition(
            &self,
            _intent: &WorkIntent,
            _record: &WorkerExecutionRecord,
            _policy: &PolicyBinding,
        ) -> AuthorizationDecision {
            AuthorizationDecision::Reject {
                reason: "containment_gate_rejected_dream_rsi".into(),
            }
        }
    }

    struct StaticTauAcalMonitor {
        tau_label: String,
    }

    impl AcalMonitor for StaticTauAcalMonitor {
        fn ingest_acal_telemetry(
            &self,
            _telemetry: &arkhe_cognition_bridge::AcalTelemetryIpc,
        ) -> Result<
            arkhe_cognition_bridge::AcalBridgeIngestReport,
            arkhe_cognition_bridge::AcalSchemaError,
        > {
            Err(arkhe_cognition_bridge::AcalSchemaError::MalformedField(
                "static test monitor".into(),
            ))
        }

        fn observe_cognitive_route_step(
            &self,
            route: &str,
            record_digest: arkhe_core::Digest32,
            confidence_bps: Option<u16>,
        ) -> crate::acal_monitor::AcalRouteObservation {
            crate::acal_monitor::AcalRouteObservation {
                route: route.to_string(),
                step_index: 1,
                monitored_evaluations: 1,
                record_digest,
                effective_noise: 0.9,
                calibrated_confidence_bps: confidence_bps,
                broadcast_attended: true,
                actual_focus_share_bps: 7_500,
                reported_focus_share_bps: 7_500,
                process_confidence_bps: confidence_bps,
                schema_active: true,
                process_model_active: true,
                broadcast_active: true,
                metacognition_active: true,
                tau_label: self.tau_label.clone(),
                monitoring_authority: "observational_only".into(),
            }
        }

        fn snapshot(&self) -> AcalMonitorSnapshot {
            AcalMonitorSnapshot {
                step_index: 1,
                previous_focus: None,
                monitored_evaluations: 1,
                last_report: None,
                last_route_observation: None,
                regime_shift: None,
                last_derived_noise_level: Some(0.9),
                last_tau_label: Some(self.tau_label.clone()),
                schema_active: true,
                process_model_active: true,
                broadcast_active: true,
                metacognition_active: true,
                monitoring_authority: "observational_only".into(),
            }
        }

        fn lesion_metacognition(&self) -> bool {
            false
        }

        fn lesion_broadcast(&self) -> bool {
            false
        }

        fn lesion_attention_schema(&self) -> bool {
            false
        }

        fn lesion_process_self_model(&self) -> bool {
            false
        }
    }

    #[tokio::test]
    async fn shadow_rsi_atomic_rollback_prevents_partial_persistence_on_calibration_or_verdict_degradation(
    ) {
        let store = Arc::new(arkhe_wormgraph::WormGraph::new());
        let base_leaf = commit_leaf_envelope("model-baseline", b"rollback-base");
        let cand_leaf = commit_leaf_envelope("model-candidate", b"rollback-cand");
        let rollback_leaf = commit_leaf_envelope("rollback-plan", b"rollback-anchor");
        let trace_ev_leaf = commit_leaf_envelope("trace-evidence", b"rollback-trace-ev");
        let base_ref = base_leaf.record_hash;
        let cand_ref = cand_leaf.record_hash;
        let rollback_ref = rollback_leaf.record_hash;
        let trace_ev_ref = trace_ev_leaf.record_hash;
        for env in [base_leaf, cand_leaf, rollback_leaf, trace_ev_leaf] {
            store.append_verified(env).await.unwrap();
        }

        let trusted_sk = SigningKey::from_bytes(&[0x55; 32]);
        let trusted_key_id = "trusted-rollback-eval".to_string();

        // Traces degradados: baseline acerta (100%), candidato erra (0%) -> candidate_recommended == false.
        let (deg_base_env, deg_base_trace) =
            make_signed_trace(&trusted_sk, trace_ev_ref, "task-deg", true, 9_000);
        let (deg_cand_env, deg_cand_trace) =
            make_signed_trace(&trusted_sk, trace_ev_ref, "task-deg", false, 9_000);
        // Traces válidos: candidato melhora acurácia e calibração.
        let (ok_base_env, ok_base_trace) =
            make_signed_trace(&trusted_sk, trace_ev_ref, "task-ok", false, 6_000);
        let (ok_cand_env, ok_cand_trace) =
            make_signed_trace(&trusted_sk, trace_ev_ref, "task-ok", true, 9_500);
        for env in [deg_base_env, deg_cand_env, ok_base_env, ok_cand_env] {
            store.append_verified(env).await.unwrap();
        }
        let initial_len = store.mmr_len().await;

        let calibration_provider = Arc::new(InMemoryCalibrationProvider::new());
        let orchestrator = Arc::new(
            DeterministicCognitiveOrchestrator::with_authorizer(
                AllowAllAuthorizer,
                Arc::clone(&store),
            )
            .with_trusted_evaluator_keys(HashMap::from([(
                trusted_key_id.clone(),
                trusted_sk.verifying_key().to_bytes(),
            )]))
            .with_calibration_provider(calibration_provider),
        );
        let token = "tok-shadow-rsi-rollback-test";
        let app = router(Arc::new(CognitiveEndpoint::new(orchestrator, token)));

        // 1. Degradação do veredito pós-consolidação -> HTTP 409 Conflict + zero persistência.
        let deg_resp = app
            .clone()
            .oneshot(make_post_json(
                "/v1/cognition/shadow-rsi",
                token,
                serde_json::to_value(ShadowRsiRequest {
                    baseline_ref: base_ref,
                    candidate_ref: cand_ref,
                    rollback_ref,
                    baseline_traces: vec![deg_base_trace],
                    candidate_traces: vec![deg_cand_trace],
                    evaluator_key_id: trusted_key_id.clone(),
                    min_accuracy_gain_bps: 1_000,
                    max_ece_regression_bps: 500,
                    cohort_id: None,
                    predicted_bps: None,
                    evidence_refs: vec![trace_ev_ref],
                    protected_intent: None,
                    policy: None,
                })
                .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(deg_resp.status(), StatusCode::CONFLICT);
        let deg_body: serde_json::Value =
            serde_json::from_slice(&to_bytes(deg_resp.into_body(), 8192).await.unwrap()).unwrap();
        assert_eq!(deg_body["code"], "COGNITION_DREAM_RSI_ROLLBACK_TRIGGERED");
        assert_eq!(
            store.mmr_len().await,
            initial_len,
            "veredito degradado não pode persistir mutação parcial no WormGraph"
        );

        // 2. Coorte calibrada solicitada sem histórico disponível -> HTTP 409 Conflict + zero persistência.
        let uncal_resp = app
            .clone()
            .oneshot(make_post_json(
                "/v1/cognition/shadow-rsi",
                token,
                serde_json::to_value(ShadowRsiRequest {
                    baseline_ref: base_ref,
                    candidate_ref: cand_ref,
                    rollback_ref,
                    baseline_traces: vec![ok_base_trace.clone()],
                    candidate_traces: vec![ok_cand_trace.clone()],
                    evaluator_key_id: trusted_key_id.clone(),
                    min_accuracy_gain_bps: 1_000,
                    max_ece_regression_bps: 500,
                    cohort_id: Some("missing-cohort".into()),
                    predicted_bps: Some(8_000),
                    evidence_refs: vec![trace_ev_ref],
                    protected_intent: None,
                    policy: None,
                })
                .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(uncal_resp.status(), StatusCode::CONFLICT);
        assert_eq!(
            store.mmr_len().await,
            initial_len,
            "calibração degradada/ausente não pode persistir mutação parcial no WormGraph"
        );

        // 3. Candidato válido dentro do portão -> HTTP 200 OK e commit atômico (+1).
        let ok_resp = app
            .oneshot(make_post_json(
                "/v1/cognition/shadow-rsi",
                token,
                serde_json::to_value(ShadowRsiRequest {
                    baseline_ref: base_ref,
                    candidate_ref: cand_ref,
                    rollback_ref,
                    baseline_traces: vec![ok_base_trace],
                    candidate_traces: vec![ok_cand_trace],
                    evaluator_key_id: trusted_key_id,
                    min_accuracy_gain_bps: 1_000,
                    max_ece_regression_bps: 500,
                    cohort_id: None,
                    predicted_bps: None,
                    evidence_refs: vec![trace_ev_ref],
                    protected_intent: None,
                    policy: None,
                })
                .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);
        assert_eq!(store.mmr_len().await, initial_len + 1);
    }

    #[tokio::test]
    async fn shadow_rsi_atomic_rollback_triggers_on_tau_hold_and_containment_rejection() {
        let store = Arc::new(arkhe_wormgraph::WormGraph::new());
        let base_leaf = commit_leaf_envelope("model-baseline", b"hold-base");
        let cand_leaf = commit_leaf_envelope("model-candidate", b"hold-cand");
        let rollback_leaf = commit_leaf_envelope("rollback-plan", b"hold-anchor");
        let trace_ev_leaf = commit_leaf_envelope("trace-evidence", b"hold-trace-ev");
        let base_ref = base_leaf.record_hash;
        let cand_ref = cand_leaf.record_hash;
        let rollback_ref = rollback_leaf.record_hash;
        let trace_ev_ref = trace_ev_leaf.record_hash;
        for env in [base_leaf, cand_leaf, rollback_leaf, trace_ev_leaf] {
            store.append_verified(env).await.unwrap();
        }

        let trusted_sk = SigningKey::from_bytes(&[0x66; 32]);
        let trusted_key_id = "trusted-hold-eval".to_string();
        let (ok_base_env, ok_base_trace) =
            make_signed_trace(&trusted_sk, trace_ev_ref, "task-hold", false, 6_000);
        let (ok_cand_env, ok_cand_trace) =
            make_signed_trace(&trusted_sk, trace_ev_ref, "task-hold", true, 9_500);
        for env in [ok_base_env, ok_cand_env] {
            store.append_verified(env).await.unwrap();
        }
        let initial_len = store.mmr_len().await;
        let initial_root = store.mmr_root().await;
        let expected_rollback_hex = rollback_ref.to_hex();

        // 1. Monitor ACAL em τ=HOLD (OOD/regime-shift) -> rollback atômico (HTTP 409),
        //    recibo de rollback vinculado a rollback_ref e zero persistência no WormGraph.
        let hold_orchestrator = Arc::new(
            DeterministicCognitiveOrchestrator::with_authorizer(
                AllowAllAuthorizer,
                Arc::clone(&store),
            )
            .with_trusted_evaluator_keys(HashMap::from([(
                trusted_key_id.clone(),
                trusted_sk.verifying_key().to_bytes(),
            )]))
            .with_acal_monitor(Arc::new(StaticTauAcalMonitor {
                tau_label: "HOLD".into(),
            })),
        );
        let hold_req = ShadowRsiRequest {
            baseline_ref: base_ref,
            candidate_ref: cand_ref,
            rollback_ref,
            baseline_traces: vec![ok_base_trace.clone()],
            candidate_traces: vec![ok_cand_trace.clone()],
            evaluator_key_id: trusted_key_id.clone(),
            min_accuracy_gain_bps: 1_000,
            max_ece_regression_bps: 500,
            cohort_id: None,
            predicted_bps: None,
            evidence_refs: vec![trace_ev_ref],
            protected_intent: None,
            policy: None,
        };
        let err = hold_orchestrator
            .evaluate_shadow_rsi(hold_req.clone())
            .await
            .unwrap_err();
        match err {
            CognitiveOrchestrationError::DreamRsiRollbackTriggered {
                rollback_ref: got_rollback_ref,
                reason,
            } => {
                assert_eq!(
                    got_rollback_ref, expected_rollback_hex,
                    "recibo de rollback em τ=HOLD deve apontar para o rollback_ref inicial"
                );
                assert!(
                    reason.contains("HOLD"),
                    "motivo do rollback deve registrar τ=HOLD; obtido: {reason}"
                );
            }
            other => panic!("esperado DreamRsiRollbackTriggered, obtido: {other:?}"),
        }
        assert_eq!(
            store.mmr_len().await,
            initial_len,
            "τ=HOLD deve acionar rollback atômico sem persistir nada no WormGraph"
        );
        assert_eq!(
            store.mmr_root().await,
            initial_root,
            "τ=HOLD deve preservar mmr_root criptograficamente idêntico ao estado inicial"
        );

        let hold_token = "tok-db-t31-hold-rollback";
        let hold_app = router(Arc::new(CognitiveEndpoint::new(
            hold_orchestrator,
            hold_token,
        )));
        let hold_http_resp = hold_app
            .oneshot(make_post_json(
                "/v1/cognition/shadow-rsi",
                hold_token,
                serde_json::to_value(hold_req).unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(hold_http_resp.status(), StatusCode::CONFLICT);
        let hold_body: serde_json::Value =
            serde_json::from_slice(&to_bytes(hold_http_resp.into_body(), 8192).await.unwrap())
                .unwrap();
        assert_eq!(hold_body["code"], "COGNITION_DREAM_RSI_ROLLBACK_TRIGGERED");
        assert_eq!(hold_body["verdict"], "ROLLBACK");
        assert_eq!(hold_body["rollback_ref"], expected_rollback_hex);
        let hold_receipt = hold_body["rollback_receipt"]
            .as_str()
            .expect("resposta HTTP 409 deve emitir rollback_receipt");
        assert_eq!(
            hold_receipt.len(),
            64,
            "rollback_receipt deve ser digest BLAKE3 hex de 64 caracteres"
        );
        assert_eq!(store.mmr_len().await, initial_len);
        assert_eq!(store.mmr_root().await, initial_root);

        // 2. Rejeição (DENY) do ContainmentGate em protected_intent -> recibo de rollback/denial
        //    vinculado ao estado inicial (rollback_ref) e zero mutação parcial persistida.
        let rejecting_orchestrator = Arc::new(
            DeterministicCognitiveOrchestrator::with_authorizer(
                RejectAllAuthorizer,
                Arc::clone(&store),
            )
            .with_trusted_evaluator_keys(HashMap::from([(
                trusted_key_id.clone(),
                trusted_sk.verifying_key().to_bytes(),
            )])),
        );
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let deny_req = ShadowRsiRequest {
            baseline_ref: base_ref,
            candidate_ref: cand_ref,
            rollback_ref,
            baseline_traces: vec![ok_base_trace],
            candidate_traces: vec![ok_cand_trace],
            evaluator_key_id: trusted_key_id,
            min_accuracy_gain_bps: 1_000,
            max_ece_regression_bps: 500,
            cohort_id: None,
            predicted_bps: None,
            evidence_refs: vec![trace_ev_ref],
            protected_intent: Some(WorkIntent {
                requested_by: "cognition-static-dev".into(),
                intent_type: WorkIntentType::DraftDocument,
                target: cand_ref,
                parameters_digest: rollback_ref,
                context: vec![],
                context_refs: vec![],
                request_identity: RequestIdentity::new(b"dream-rsi-containment-reject"),
                claimed_created_at: now,
            }),
            policy: Some(PolicyBinding {
                policy_id: "dream-rsi-test".into(),
                version: 1,
                policy_digest: Digest32::blake3(b"TEST:POLICY:v1\0", b"p1"),
            }),
        };
        let reject_err = rejecting_orchestrator
            .evaluate_shadow_rsi(deny_req.clone())
            .await
            .unwrap_err();
        match reject_err {
            CognitiveOrchestrationError::ContainmentRejected(reason) => {
                assert!(
                    reason.contains("containment_gate_rejected_dream_rsi"),
                    "motivo de DENY do ContainmentGate deve ser preservado; obtido: {reason}"
                );
                assert!(
                    reason.contains(&format!("rollback_ref={expected_rollback_hex}")),
                    "erro de DENY deve vincular rollback_ref do estado inicial; obtido: {reason}"
                );
                assert!(
                    reason.contains("rollback_receipt="),
                    "erro de DENY deve emitir rollback_receipt determinístico; obtido: {reason}"
                );
            }
            other => panic!("esperado ContainmentRejected, obtido: {other:?}"),
        }
        assert_eq!(
            store.mmr_len().await,
            initial_len,
            "rejeição no ContainmentGate não pode deixar mutação parcial persistida no WormGraph"
        );
        assert_eq!(
            store.mmr_root().await,
            initial_root,
            "rejeição no ContainmentGate deve restaurar mmr_root idêntico ao estado inicial"
        );

        let deny_token = "tok-db-t31-containment-deny";
        let deny_app = router(Arc::new(CognitiveEndpoint::new(
            rejecting_orchestrator,
            deny_token,
        )));
        let deny_http_resp = deny_app
            .oneshot(make_post_json(
                "/v1/cognition/shadow-rsi",
                deny_token,
                serde_json::to_value(deny_req).unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(deny_http_resp.status(), StatusCode::FORBIDDEN);
        let deny_body: serde_json::Value =
            serde_json::from_slice(&to_bytes(deny_http_resp.into_body(), 8192).await.unwrap())
                .unwrap();
        assert_eq!(deny_body["code"], "COGNITION_CONTAINMENT_REJECTED");
        assert_eq!(deny_body["verdict"], "DENY");
        let denial_receipt = deny_body["denial_receipt"]
            .as_str()
            .expect("resposta HTTP 403 pós-DENY deve emitir denial_receipt");
        assert_eq!(
            denial_receipt.len(),
            64,
            "denial_receipt deve ser digest BLAKE3 hex de 64 caracteres"
        );
        let deny_msg = deny_body["message"].as_str().unwrap_or_default();
        assert!(
            deny_msg.contains(&format!("rollback_ref={expected_rollback_hex}")),
            "recibo HTTP pós-DENY deve vincular rollback_ref inicial; obtido: {deny_msg}"
        );
        assert!(
            deny_msg.contains("rollback_receipt="),
            "recibo HTTP pós-DENY deve carregar rollback_receipt; obtido: {deny_msg}"
        );
        assert_eq!(store.mmr_len().await, initial_len);
        assert_eq!(store.mmr_root().await, initial_root);
    }

    #[test]
    fn parse_shadow_rsi_evaluator_pubkeys_rejects_duplicate_json_keys() {
        let pk_a = hex::encode(
            SigningKey::from_bytes(&[0x11; 32])
                .verifying_key()
                .to_bytes(),
        );
        let pk_b = hex::encode(
            SigningKey::from_bytes(&[0x22; 32])
                .verifying_key()
                .to_bytes(),
        );

        let valid_json = format!(r#"{{"eval-a":"{pk_a}","eval-b":"{pk_b}"}}"#);
        let parsed = parse_shadow_rsi_evaluator_pubkeys(&valid_json)
            .expect("JSON com chaves distintas deve ser aceito");
        assert_eq!(parsed.len(), 2);

        let dup_json = format!(r#"{{"eval-a":"{pk_a}","eval-a":"{pk_b}"}}"#);
        let err = parse_shadow_rsi_evaluator_pubkeys(&dup_json).expect_err(
            "chave duplicada em JSON de ARKHE_SHADOW_RSI_EVALUATOR_PUBKEYS deve falhar fechado",
        );
        assert!(
            err.contains(SHADOW_RSI_EVALUATOR_PUBKEYS_ENV),
            "erro deve citar {SHADOW_RSI_EVALUATOR_PUBKEYS_ENV}: {err}"
        );
    }
}
