//! SDK cliente compartilhado e contratos tipados para o `arkhe-runtime`.
//!
//! Centraliza os DTOs canônicos (`ProposedWork`, `SimpleWorkRequest`,
//! `CognitionHandoffEnvelope`, `WorkIntent`, `TelemetryInput`,
//! `SignedHostTelemetryBundle`, `AgiPipelineReceiptBundle`, `WorkExecutionResponse`)
//! e o cliente assíncrono `ArkheRuntimeClient` para `/v1/work`,
//! `/v1/work/simple`, `/v1/cognition/handoff`, `/v1/evidence/{digest}` e
//! `/v1/objects/{kind}/{digest}`, evitando drift de contrato entre `arkhe-chain`,
//! `arkhe-os`, `arkhe-solana`, `quadratic-agi` e `arkhe`.
//!
//! # Isolamento de rede para token estático
//!
//! O uso de token Bearer estático compartilhado (`ARKHE_API_TOKEN`) exige
//! isolamento em rede privada (VPC/mesh interno ou loopback) até a adoção
//! futura de tokens delegados de curta duração ou mTLS ponta a ponta.

#![deny(unsafe_code)]

use std::time::Duration;

pub use arkhe_core::{
    evidence::EvidenceEnvelope,
    review::{HumanReviewEvidence, ReviewDecision},
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    worker::{ClassificationBinding, CognitiveOperation, WorkerExecutionRecord},
    Digest32,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Timeout padrão aplicado às chamadas HTTP do `ArkheRuntimeClient`.
pub const DEFAULT_CLIENT_TIMEOUT: Duration = Duration::from_secs(15);

/// Instantâneo de telemetria enviado da orquestração Rust para o motor cognitivo Python/JAX.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetryInput {
    pub cpu_usage: f64,
    pub network_latency: f64,
    pub active_connections: f64,
    pub memory_usage: f64,
    #[serde(default)]
    pub external_goal: Option<String>,
}

impl Default for TelemetryInput {
    fn default() -> Self {
        Self {
            cpu_usage: 25.0,
            network_latency: 15.0,
            active_connections: 10.0,
            memory_usage: 30.0,
            external_goal: None,
        }
    }
}

/// Métricas opcionais de `step-delta` RSI incluídas na atestação assinada pelo host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostRsiStepDeltaPayload {
    pub weight_norm_e6: u64,
    pub loss_before_e6: u64,
    pub loss_after_e6: u64,
    pub entropy_e6: u64,
    pub min_entropy_e6: u64,
    pub max_entropy_e6: u64,
    pub max_loss_delta_e6: u64,
}

/// Carga canônica de telemetria e estado anterior atestada pelo host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostTelemetryPayload {
    pub intent_digest: Digest32,
    pub prev_safety_e6: u64,
    pub prev_utility_e6: u64,
    pub prev_capability_e6: u64,
    pub prev_violations: u64,
    pub next_safety_e6: u64,
    pub next_utility_e6: u64,
    pub next_capability_e6: u64,
    pub next_violations: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub perturbation_radius_e6: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rsi_step_delta: Option<HostRsiStepDeltaPayload>,
    pub issued_at: i64,
}

/// Pacote de telemetria e estado anterior assinado com Ed25519 pelo host confiável.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedHostTelemetryBundle {
    pub payload: HostTelemetryPayload,
    /// Assinatura Ed25519 (64 bytes em hexadecimal) sobre `canonical_signing_bytes()`.
    pub signature_hex: String,
}

/// Contrato canônico aceito por `POST /v1/work` no `arkhe-runtime`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposedWork {
    pub intent: WorkIntent,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_record: Option<WorkerExecutionRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry: Option<TelemetryInput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry_attestation: Option<SignedHostTelemetryBundle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_decision: Option<ReviewDecision>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_review: Option<HumanReviewEvidence>,
}

impl ProposedWork {
    /// Constrói um `ProposedWork` canônico a partir de prompt, capacidade e ator.
    ///
    /// Gera digests determinísticos BLAKE3 para `target`, `parameters_digest` e
    /// `request_identity`, e inclui telemetria inicial para avaliação cognitiva.
    #[must_use]
    pub fn from_prompt(
        requested_by: impl Into<String>,
        prompt: &str,
        capability: &str,
        trust_anchor: Option<&str>,
        claimed_created_at: i64,
    ) -> Self {
        let actor = requested_by.into();
        let intent_type = map_capability_to_intent_type(capability);
        let target_input = format!(
            "{}|{}",
            capability.trim(),
            trust_anchor.unwrap_or("default")
        );
        let target = Digest32::blake3(b"AKG:CLIENT:TARGET:v1\0", target_input.as_bytes());
        let parameters_digest = Digest32::blake3(b"AKG:CLIENT:PARAMS:v1\0", prompt.as_bytes());
        let identity_seed = format!("{actor}|{capability}|{prompt}|{claimed_created_at}");
        let request_identity = RequestIdentity::new(identity_seed.as_bytes());
        let intent = WorkIntent {
            requested_by: actor,
            intent_type,
            target,
            parameters_digest,
            context: Vec::new(),
            context_refs: Vec::new(),
            request_identity,
            claimed_created_at,
        };
        let input_digest = intent.digest();
        let output_digest =
            Digest32::blake3(b"AKG:CLIENT:PROPOSAL:v1\0", parameters_digest.0.as_slice());
        let worker_record = WorkerExecutionRecord {
            classification: None,
            operation: Some(CognitiveOperation::Analyze),
            module_id: "arkhe-runtime-client".into(),
            module_version: env!("CARGO_PKG_VERSION").into(),
            input_digest,
            output_digest,
            evidence_refs: Vec::new(),
            confidence_bps: None,
            uncertainty_note: Some("proposta submetida via arkhe-runtime-client".into()),
            execution_id: format!("client:{}", output_digest.to_hex()),
        };
        Self {
            intent,
            worker_record: Some(worker_record),
            telemetry: Some(TelemetryInput {
                external_goal: Some(capability.trim().to_string()),
                ..TelemetryInput::default()
            }),
            telemetry_attestation: None,
            review_decision: None,
            human_review: None,
        }
    }
}

/// Mapeia um nome de capacidade/ação para o `WorkIntentType` canônico.
#[must_use]
pub fn map_capability_to_intent_type(capability: &str) -> WorkIntentType {
    match capability.trim().to_ascii_lowercase().as_str() {
        "publish" | "swap" | "solana_swap" | "ap2_attest" | "payment" => WorkIntentType::Publish,
        "approve_expense" | "expense" => WorkIntentType::ApproveExpense,
        "hire" => WorkIntentType::Hire,
        "fire" => WorkIntentType::Fire,
        "sign_contract" => WorkIntentType::SignContract,
        "release_software" | "release" => WorkIntentType::ReleaseSoftware,
        "draft_document" | "draft" => WorkIntentType::DraftDocument,
        "query" | "query_knowledge_base" => WorkIntentType::QueryKnowledgeBase,
        "triage" | "triage_report" => WorkIntentType::TriageReport,
        "implement" => WorkIntentType::Implement,
        _ => WorkIntentType::Simulate,
    }
}

/// Conjunto de envelopes causalmente encadeados persistidos pelo pipeline AGI de 5 camadas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgiPipelineReceiptBundle {
    pub intent_digest: Digest32,
    pub policy_digest: Digest32,
    pub formal_verdict_code: String,
    pub cognitive_proposal: EvidenceEnvelope,
    pub formal_verdict: EvidenceEnvelope,
    pub work_authorization: EvidenceEnvelope,
    pub execution_receipt: EvidenceEnvelope,
}

/// Resposta tipada retornada por `POST /v1/work` no `arkhe-runtime`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkExecutionResponse {
    pub record_hash: String,
    pub intent_digest: String,
    pub worker_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cognitive_proposal_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formal_verdict_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formal_verdict: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_receipt_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_receipt_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_bundle: Option<AgiPipelineReceiptBundle>,
}

/// Payload simplificado aceito por `POST /v1/work/simple` no `arkhe-runtime`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimpleWorkRequest {
    pub prompt: String,
    pub capability: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_anchor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry: Option<TelemetryInput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry_attestation: Option<SignedHostTelemetryBundle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_record: Option<WorkerExecutionRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_decision: Option<ReviewDecision>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_review: Option<HumanReviewEvidence>,
}

impl SimpleWorkRequest {
    /// Cria uma requisição simplificada de trabalho para `POST /v1/work/simple`.
    #[must_use]
    pub fn new(prompt: impl Into<String>, capability: impl Into<String>) -> Self {
        Self {
            prompt: prompt.into(),
            capability: capability.into(),
            requested_by: None,
            trust_anchor: None,
            telemetry: None,
            telemetry_attestation: None,
            worker_record: None,
            review_decision: None,
            human_review: None,
        }
    }

    /// Define o ator (`requested_by`) validado contra `ARKHE_ALLOWED_ACTORS`.
    #[must_use]
    pub fn with_requested_by(mut self, actor: impl Into<String>) -> Self {
        let trimmed = actor.into().trim().to_string();
        self.requested_by = (!trimmed.is_empty()).then_some(trimmed);
        self
    }

    /// Define a âncora de confiança opcional da requisição.
    #[must_use]
    pub fn with_trust_anchor(mut self, trust_anchor: Option<String>) -> Self {
        self.trust_anchor = trust_anchor
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self
    }

    /// Define a telemetria opcional enviada ao motor cognitivo.
    #[must_use]
    pub fn with_telemetry(mut self, telemetry: TelemetryInput) -> Self {
        self.telemetry = Some(telemetry);
        self
    }
}

/// Resposta tipada retornada por `POST /v1/work/simple` no `arkhe-runtime`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimpleWorkResponse {
    pub record_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formal_verdict: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_receipt_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_tokens: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<usize>,
}

/// Registro de execução cognitiva aceito por `POST /v1/cognition/handoff`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CognitionHandoffRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classification: Option<ClassificationBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<CognitiveOperation>,
    pub module_id: String,
    pub module_version: String,
    pub input_digest: String,
    pub output_digest: String,
    pub evidence_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence_bps: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uncertainty_note: Option<String>,
    pub execution_id: String,
}

/// Envelope de handoff cognitivo aceito por `POST /v1/cognition/handoff`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CognitionHandoffEnvelope {
    pub worker_record: CognitionHandoffRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry_attestation: Option<SignedHostTelemetryBundle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_decision: Option<ReviewDecision>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_review: Option<HumanReviewEvidence>,
}

/// Resposta tipada retornada por `POST /v1/cognition/handoff` no `arkhe-runtime`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CognitionHandoffResponse {
    pub status: String,
    pub record_hash: String,
    pub worker_digest: String,
    pub execution_id: String,
    pub intent_digest: String,
    #[serde(default)]
    pub causal_envelopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formal_verdict: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formal_verdict_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_hash: Option<String>,
}

/// Erros retornados pelo `ArkheRuntimeClient`.
#[derive(Debug, Error)]
pub enum RuntimeClientError {
    #[error("URL base do arkhe-runtime inválida ou vazia")]
    InvalidBaseUrl,
    #[error("digest hexadecimal inválido: {0}")]
    InvalidDigest(String),
    #[error("erro de transporte HTTP para {url}: {source}")]
    Transport {
        url: String,
        #[source]
        source: reqwest::Error,
    },
    #[error("arkhe-runtime retornou HTTP {status}: {body}")]
    HttpStatus { status: u16, body: String },
    #[error("resposta JSON inválida do arkhe-runtime: {0}")]
    InvalidResponse(String),
}

/// Cliente HTTP assíncrono canônico para o `arkhe-runtime`.
#[derive(Debug, Clone)]
pub struct ArkheRuntimeClient {
    base_url: String,
    bearer_token: Option<String>,
    http: reqwest::Client,
}

impl ArkheRuntimeClient {
    /// Cria um novo cliente com timeout padrão de 15 segundos.
    pub fn new(
        base_url: impl Into<String>,
        bearer_token: Option<String>,
    ) -> Result<Self, RuntimeClientError> {
        Self::with_timeout(base_url, bearer_token, DEFAULT_CLIENT_TIMEOUT)
    }

    /// Cria um novo cliente com timeout configurável.
    pub fn with_timeout(
        base_url: impl Into<String>,
        bearer_token: Option<String>,
        timeout: Duration,
    ) -> Result<Self, RuntimeClientError> {
        let http = reqwest::Client::builder()
            .connect_timeout(timeout.min(Duration::from_secs(5)))
            .timeout(timeout)
            .build()
            .map_err(|source| RuntimeClientError::Transport {
                url: "client-builder".into(),
                source,
            })?;
        Self::with_client(base_url, bearer_token, http)
    }

    /// Cria um cliente reutilizando uma instância `reqwest::Client`.
    pub fn with_client(
        base_url: impl Into<String>,
        bearer_token: Option<String>,
        http: reqwest::Client,
    ) -> Result<Self, RuntimeClientError> {
        let trimmed = base_url.into().trim().trim_end_matches('/').to_string();
        if trimmed.is_empty() {
            return Err(RuntimeClientError::InvalidBaseUrl);
        }
        Ok(Self {
            base_url: trimmed,
            bearer_token: bearer_token.filter(|t| !t.trim().is_empty()),
            http,
        })
    }

    /// Retorna a URL base normalizada do `arkhe-runtime`.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn apply_auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match &self.bearer_token {
            Some(token) => req.bearer_auth(token),
            None => req,
        }
    }

    /// Submete um `ProposedWork` ao endpoint canônico `POST /v1/work`.
    pub async fn submit_work(
        &self,
        work: &ProposedWork,
    ) -> Result<WorkExecutionResponse, RuntimeClientError> {
        let url = format!("{}/v1/work", self.base_url);
        let resp = self
            .apply_auth(self.http.post(&url).json(work))
            .send()
            .await
            .map_err(|source| RuntimeClientError::Transport {
                url: url.clone(),
                source,
            })?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(RuntimeClientError::HttpStatus {
                status: status.as_u16(),
                body,
            });
        }
        resp.json::<WorkExecutionResponse>()
            .await
            .map_err(|e| RuntimeClientError::InvalidResponse(e.to_string()))
    }

    /// Submete um `SimpleWorkRequest` ao adaptador de borda `POST /v1/work/simple`.
    pub async fn submit_simple_work(
        &self,
        req: &SimpleWorkRequest,
    ) -> Result<SimpleWorkResponse, RuntimeClientError> {
        let url = format!("{}/v1/work/simple", self.base_url);
        let resp = self
            .apply_auth(self.http.post(&url).json(req))
            .send()
            .await
            .map_err(|source| RuntimeClientError::Transport {
                url: url.clone(),
                source,
            })?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(RuntimeClientError::HttpStatus {
                status: status.as_u16(),
                body,
            });
        }
        resp.json::<SimpleWorkResponse>()
            .await
            .map_err(|e| RuntimeClientError::InvalidResponse(e.to_string()))
    }

    /// Envia um `CognitionHandoffEnvelope` ao endpoint `POST /v1/cognition/handoff`.
    pub async fn submit_cognition_handoff(
        &self,
        envelope: &CognitionHandoffEnvelope,
    ) -> Result<CognitionHandoffResponse, RuntimeClientError> {
        let url = format!("{}/v1/cognition/handoff", self.base_url);
        let resp = self
            .apply_auth(self.http.post(&url).json(envelope))
            .send()
            .await
            .map_err(|source| RuntimeClientError::Transport {
                url: url.clone(),
                source,
            })?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(RuntimeClientError::HttpStatus {
                status: status.as_u16(),
                body,
            });
        }
        resp.json::<CognitionHandoffResponse>()
            .await
            .map_err(|e| RuntimeClientError::InvalidResponse(e.to_string()))
    }

    /// Consulta um `EvidenceEnvelope` persistido no `PgWormGraph` via `GET /v1/evidence/{digest}`.
    pub async fn get_evidence(
        &self,
        digest_hex: &str,
    ) -> Result<EvidenceEnvelope, RuntimeClientError> {
        validate_digest_hex(digest_hex)?;
        let url = format!("{}/v1/evidence/{digest_hex}", self.base_url);
        let resp = self
            .apply_auth(self.http.get(&url))
            .send()
            .await
            .map_err(|source| RuntimeClientError::Transport {
                url: url.clone(),
                source,
            })?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(RuntimeClientError::HttpStatus {
                status: status.as_u16(),
                body,
            });
        }
        resp.json::<EvidenceEnvelope>()
            .await
            .map_err(|e| RuntimeClientError::InvalidResponse(e.to_string()))
    }

    /// Obtém os bytes canônicos de um objeto persistido via `GET /v1/objects/{kind}/{digest}`.
    pub async fn get_object(
        &self,
        kind: &str,
        digest_hex: &str,
    ) -> Result<Vec<u8>, RuntimeClientError> {
        validate_digest_hex(digest_hex)?;
        let url = format!("{}/v1/objects/{kind}/{digest_hex}", self.base_url);
        let resp = self
            .apply_auth(self.http.get(&url))
            .send()
            .await
            .map_err(|source| RuntimeClientError::Transport {
                url: url.clone(),
                source,
            })?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(RuntimeClientError::HttpStatus {
                status: status.as_u16(),
                body,
            });
        }
        resp.bytes()
            .await
            .map(|b| b.to_vec())
            .map_err(|e| RuntimeClientError::InvalidResponse(e.to_string()))
    }

    /// Verifica a sonda de liveness `GET /healthz` do `arkhe-runtime`.
    pub async fn healthz(&self) -> Result<Value, RuntimeClientError> {
        let url = format!("{}/healthz", self.base_url);
        let resp =
            self.http
                .get(&url)
                .send()
                .await
                .map_err(|source| RuntimeClientError::Transport {
                    url: url.clone(),
                    source,
                })?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(RuntimeClientError::HttpStatus {
                status: status.as_u16(),
                body,
            });
        }
        resp.json::<Value>()
            .await
            .map_err(|e| RuntimeClientError::InvalidResponse(e.to_string()))
    }
}

fn validate_digest_hex(digest_hex: &str) -> Result<(), RuntimeClientError> {
    let bytes = hex::decode(digest_hex)
        .map_err(|_| RuntimeClientError::InvalidDigest(digest_hex.to_string()))?;
    if bytes.len() != 32 {
        return Err(RuntimeClientError::InvalidDigest(digest_hex.to_string()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        extract::Path,
        http::HeaderMap,
        routing::{get, post},
        Json, Router,
    };
    use tokio::net::TcpListener;

    #[test]
    fn proposed_work_roundtrips_json_without_unknown_fields() {
        let work = ProposedWork::from_prompt(
            "operator-1",
            "analisar telemetria",
            "simulate",
            Some("anchor-v1"),
            1_700_000_000,
        );
        let encoded = serde_json::to_string(&work).expect("serialize ProposedWork");
        let decoded: ProposedWork =
            serde_json::from_str(&encoded).expect("deserialize ProposedWork");
        assert_eq!(decoded.intent.requested_by, "operator-1");
        assert_eq!(decoded.intent.intent_type, WorkIntentType::Simulate);
        assert!(decoded.worker_record.is_some());
        assert!(decoded.telemetry.is_some());
    }

    #[tokio::test]
    async fn client_calls_work_evidence_and_objects_endpoints() {
        let expected_digest = Digest32::blake3(b"test", b"envelope");
        let expected_hex = expected_digest.to_hex();
        let envelope = EvidenceEnvelope {
            record_hash: expected_digest,
            kind: "work-authorization".into(),
            subject: Digest32::blake3(b"test", b"intent"),
            payload_digest: Digest32::blake3(b"test", b"worker"),
            policy_digest: Some(Digest32::blake3(b"test", b"policy")),
            causal_parents: vec![],
        };
        let env_clone = envelope.clone();
        let expected_hex_clone = expected_hex.clone();

        let app = Router::new()
            .route(
                "/v1/work",
                post(
                    move |headers: HeaderMap, Json(work): Json<ProposedWork>| async move {
                        assert_eq!(
                            headers.get("authorization").and_then(|v| v.to_str().ok()),
                            Some("Bearer secret-token")
                        );
                        Json(WorkExecutionResponse {
                            record_hash: expected_hex_clone.clone(),
                            intent_digest: work.intent.digest().to_hex(),
                            worker_digest: work
                                .worker_record
                                .as_ref()
                                .map(|w| w.digest().to_hex())
                                .unwrap_or_default(),
                            cognitive_proposal_hash: None,
                            formal_verdict_hash: None,
                            formal_verdict: Some("OK".into()),
                            execution_receipt_digest: None,
                            execution_receipt_hex: None,
                            receipt_bundle: None,
                        })
                    },
                ),
            )
            .route(
                "/v1/evidence/{digest}",
                get(move |Path(_digest): Path<String>| async move { Json(env_clone.clone()) }),
            )
            .route(
                "/v1/objects/{kind}/{digest}",
                get(|Path((kind, _digest)): Path<(String, String)>| async move {
                    format!("canonical:{kind}").into_bytes()
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client =
            ArkheRuntimeClient::new(format!("http://{addr}"), Some("secret-token".into())).unwrap();
        let work = ProposedWork::from_prompt("actor", "hello", "simulate", None, 100);
        let res = client.submit_work(&work).await.unwrap();
        assert_eq!(res.record_hash, expected_hex);
        assert_eq!(res.formal_verdict.as_deref(), Some("OK"));

        let got_env = client.get_evidence(&expected_hex).await.unwrap();
        assert_eq!(got_env, envelope);

        let obj_bytes = client
            .get_object("WorkIntent", &expected_hex)
            .await
            .unwrap();
        assert_eq!(obj_bytes, b"canonical:WorkIntent");

        server.abort();
    }

    #[tokio::test]
    async fn client_calls_simple_work_and_cognition_handoff_with_static_bearer() {
        let expected_hash = Digest32::blake3(b"test", b"simple-work").to_hex();
        let expected_hash_simple = expected_hash.clone();
        let expected_hash_handoff = expected_hash.clone();

        let app = Router::new()
            .route(
                "/v1/work/simple",
                post(
                    move |headers: HeaderMap, Json(req): Json<SimpleWorkRequest>| {
                        let hash = expected_hash_simple.clone();
                        async move {
                            assert_eq!(
                                headers.get("authorization").and_then(|v| v.to_str().ok()),
                                Some("Bearer static-edge-token")
                            );
                            assert_eq!(req.requested_by.as_deref(), Some("arkhe-cli-tui"));
                            assert_eq!(req.prompt, "verificar postura do nó");
                            Json(SimpleWorkResponse {
                                record_hash: hash,
                                intent_digest: Some("1".repeat(64)),
                                worker_digest: Some("2".repeat(64)),
                                formal_verdict: Some("OK".into()),
                                execution_receipt_digest: Some("3".repeat(64)),
                                output: Some("OK".into()),
                                model_id: Some("arkhe-runtime".into()),
                                cost: Some(0.0),
                                input_tokens: Some(6),
                                output_tokens: Some(0),
                            })
                        }
                    },
                ),
            )
            .route(
                "/v1/cognition/handoff",
                post(
                    move |headers: HeaderMap, Json(env): Json<CognitionHandoffEnvelope>| {
                        let hash = expected_hash_handoff.clone();
                        async move {
                            assert_eq!(
                                headers.get("authorization").and_then(|v| v.to_str().ok()),
                                Some("Bearer static-edge-token")
                            );
                            assert_eq!(env.worker_record.module_id, "quadratic-agi");
                            assert_eq!(env.worker_record.evidence_refs.len(), 2);
                            Json(CognitionHandoffResponse {
                                status: "admitted".into(),
                                record_hash: hash.clone(),
                                worker_digest: hash.clone(),
                                execution_id: env.worker_record.execution_id,
                                intent_digest: "4".repeat(64),
                                causal_envelopes: vec![hash],
                                formal_verdict: Some("OK".into()),
                                formal_verdict_hash: None,
                                authorization_hash: None,
                            })
                        }
                    },
                ),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client =
            ArkheRuntimeClient::new(format!("http://{addr}"), Some("static-edge-token".into()))
                .unwrap();

        let simple_req = SimpleWorkRequest::new("verificar postura do nó", "simulate")
            .with_requested_by("arkhe-cli-tui");
        let simple_res = client.submit_simple_work(&simple_req).await.unwrap();
        assert_eq!(simple_res.record_hash, expected_hash);
        assert_eq!(simple_res.formal_verdict.as_deref(), Some("OK"));

        let handoff_env = CognitionHandoffEnvelope {
            worker_record: CognitionHandoffRecord {
                classification: None,
                operation: Some(CognitiveOperation::Analyze),
                module_id: "quadratic-agi".into(),
                module_version: "0.1.0".into(),
                input_digest: "a".repeat(64),
                output_digest: "b".repeat(64),
                evidence_refs: vec!["c".repeat(64), "d".repeat(64)],
                confidence_bps: Some(9500),
                uncertainty_note: None,
                execution_id: "exec-handoff-1".into(),
            },
            telemetry_attestation: None,
            review_decision: None,
            human_review: None,
        };
        let handoff_res = client.submit_cognition_handoff(&handoff_env).await.unwrap();
        assert_eq!(handoff_res.status, "admitted");
        assert_eq!(handoff_res.execution_id, "exec-handoff-1");

        server.abort();
    }
}
