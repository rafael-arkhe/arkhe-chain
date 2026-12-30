//! AKG-ASK-0001 — the `/v1/ask` pipeline: retrieve → generate → REFUSE the
//! unsupported.
//!
//! Job-plan skeleton: every external dependency (LLM, vector store, identity
//! provider) is a trait with an in-memory default, and the one component
//! that is real today is the differential — the `CitationVerifier` from
//! arkhe-rag (AKG-CITE-0001). A claim is returned only when every entity in
//! it occurs literally in the chunk it cites; otherwise the endpoint refuses
//! with 422 and returns nothing. A RAG pipeline that refuses to return
//! unsupported claims.
//!
//! Week map (see `ops/jobplan/docker-compose.yml`):
//! - Week 2: `AzureOpenAiProvider` (reqwest) and `PgVectorStore` (sqlx)
//!   replace the in-memory defaults behind these same traits.
//! - Week 3: Keycloak JWT middleware authenticates tenant identity by default;
//!   header identity remains an explicit development option.
//! - Week 4: the proof digest is anchored through the outbox (Kafka relay).
//! - Week 5: OTel spans + `/metrics`.

use arkhe_cognition_sdk::Digest32;
use arkhe_rag::citation::{CitationVerifier, Claim, Evidence, OverlapVerifier};
use arkhe_rag::ncm_harness::ClaimData;
use async_trait::async_trait;
use tracing::Instrument;

pub use arkhe_rag::citation::CitationError;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredChunk {
    pub tenant_id: String,
    pub id: String,
    pub text: String,
}

#[async_trait]
pub trait ChunkStore: Send + Sync {
    async fn retrieve(
        &self,
        tenant_id: &str,
        query: &str,
        k: usize,
    ) -> Result<Vec<StoredChunk>, String>;

    async fn retrieve_evidenced(
        &self,
        tenant_id: &str,
        query: &str,
        k: usize,
    ) -> Result<RetrievalBatch, String> {
        Ok(RetrievalBatch {
            chunks: self.retrieve(tenant_id, query, k).await?,
            evidence: vec![],
        })
    }
}

pub struct RetrievalBatch {
    pub chunks: Vec<StoredChunk>,
    pub evidence: Vec<crate::providers::invariant::ChunkEvidence>,
}

#[derive(Debug, Clone)]
pub struct GeneratedAnswer {
    pub answer: String,
    pub claims: Vec<ClaimData>,
}

#[async_trait]
pub trait LlmProvider: Send + Sync {
    async fn answer(&self, query: &str, chunks: &[StoredChunk]) -> Result<GeneratedAnswer, String>;

    /// Gera a resposta emitindo chunks textuais incrementais via `delta_tx` antes de
    /// retornar o [`GeneratedAnswer`] consolidado para verificação *fail-closed* no
    /// `CitationVerifier`. Provedores sem streaming nativo herdam o fallback para `answer`.
    async fn stream_answer(
        &self,
        query: &str,
        chunks: &[StoredChunk],
        delta_tx: tokio::sync::mpsc::Sender<String>,
    ) -> Result<GeneratedAnswer, String> {
        let _ = delta_tx;
        self.answer(query, chunks).await
    }
}

/// Embeds text into the vector space the chunk store indexes. Implemented
/// by the real provider (Azure OpenAI) and by test doubles.
#[async_trait]
pub trait Embedder: Send + Sync {
    async fn embed(&self, text: &str) -> Result<Vec<f32>, String>;
}

#[async_trait]
impl<T: ChunkStore + ?Sized> ChunkStore for Box<T> {
    async fn retrieve_evidenced(
        &self,
        tenant_id: &str,
        query: &str,
        k: usize,
    ) -> Result<RetrievalBatch, String> {
        (**self).retrieve_evidenced(tenant_id, query, k).await
    }
    async fn retrieve(
        &self,
        tenant_id: &str,
        query: &str,
        k: usize,
    ) -> Result<Vec<StoredChunk>, String> {
        (**self).retrieve(tenant_id, query, k).await
    }
}

#[async_trait]
impl<T: LlmProvider + ?Sized> LlmProvider for Box<T> {
    async fn answer(&self, query: &str, chunks: &[StoredChunk]) -> Result<GeneratedAnswer, String> {
        (**self).answer(query, chunks).await
    }

    async fn stream_answer(
        &self,
        query: &str,
        chunks: &[StoredChunk],
        delta_tx: tokio::sync::mpsc::Sender<String>,
    ) -> Result<GeneratedAnswer, String> {
        (**self).stream_answer(query, chunks, delta_tx).await
    }
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CitationProof {
    pub tenant_id: String,
    /// Evidence ids the returned claims cite, in first-citation order.
    pub evidence_ids: Vec<String>,
    /// BLAKE3 over the claims and their cited evidence, domain-separated.
    pub record_digest: Digest32,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskResponse {
    pub answer: String,
    pub claims: Vec<ClaimData>,
    pub citation_proof: CitationProof,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chunk_evidence: Vec<crate::providers::invariant::ChunkEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custody_receipt: Option<arkhe_custody::bundle::CustodyCommitResponse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custody_proof: Option<crate::events::AskAnchorCustodyProof>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custody_receipt_id: Option<String>,
}

#[derive(Debug, PartialEq)]
pub enum AskError {
    EmptyQuery,
    Unauthorized,
    Store(String),
    Llm(String),
    /// The differential: a claim cites an entity that does not occur
    /// literally in the cited chunk (or with insufficient overlap). Nothing
    /// is returned to the caller.
    UnsupportedClaim(CitationError),
}

/// Evento emitido pelo endpoint SSE `POST /v1/ask/stream`.
///
/// O evento [`AskStreamEvent::Verified`] só é liberado após aprovação integral
/// no `CitationVerifier`; qualquer alegação não suportada emite
/// [`AskStreamEvent::Refused`] e encerra o fluxo sem jamais emitir `verified`.
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum AskStreamEvent {
    Delta(String),
    Verified(AskResponse),
    Refused(CitationError),
}

impl AskStreamEvent {
    /// Nome canônico do evento SSE (`delta`, `verified` ou `refused`).
    pub const fn event_name(&self) -> &'static str {
        match self {
            Self::Delta(_) => "delta",
            Self::Verified(_) => "verified",
            Self::Refused(_) => "refused",
        }
    }

    /// Serializa o payload JSON enviado no campo `data:` do frame SSE.
    pub fn to_sse_json(&self) -> serde_json::Value {
        match self {
            Self::Delta(text) => serde_json::json!({ "text": text }),
            Self::Verified(response) => {
                serde_json::to_value(response).unwrap_or_else(|_| serde_json::json!({}))
            }
            Self::Refused(err) => citation_error_json(err),
        }
    }
}

/// Serialização JSON canônica e *fail-closed* de [`CitationError`], compartilhada
/// entre `POST /v1/ask` (HTTP 422) e `POST /v1/ask/stream` (evento SSE `refused`).
pub fn citation_error_json(err: &CitationError) -> serde_json::Value {
    match err {
        CitationError::EntityNotInEvidence { entity, chunk } => serde_json::json!({
            "error": "unsupported_claim",
            "entity": entity,
            "chunk": chunk,
        }),
        CitationError::InsufficientSupport { claim, score } => serde_json::json!({
            "error": "insufficient_support",
            "claim": claim,
            "score": score,
        }),
        CitationError::UnknownEvidence(id) => serde_json::json!({
            "error": "unknown_evidence",
            "evidence_id": id,
        }),
        CitationError::SemanticContradiction {
            claim,
            chunk,
            verdict,
            entailment_score,
            contradiction_score,
        } => serde_json::json!({
            "error": "semantic_contradiction",
            "claim": claim,
            "chunk": chunk,
            "verdict": verdict.as_str(),
            "entailment_score": entailment_score,
            "contradiction_score": contradiction_score,
        }),
        CitationError::SuspiciousUnicodeObfuscation { codepoint } => serde_json::json!({
            "error": "suspicious_unicode_obfuscation",
            "codepoint": codepoint,
        }),
        CitationError::InvalidThreshold { value } => serde_json::json!({
            "error": "invalid_threshold",
            "value": value.to_string(),
        }),
        CitationError::InvalidNliScore {
            contradiction,
            neutral,
            entailment,
        } => serde_json::json!({
            "error": "invalid_nli_score",
            "contradiction": contradiction.to_string(),
            "neutral": neutral.to_string(),
            "entailment": entailment.to_string(),
        }),
    }
}

/// Configuração canônica do backend de inferência LLM do `arkhe-ask`.
///
/// Unifica Azure OpenAI, Ollama local com pin de `model_digest` e servidores
/// compatíveis com a API OpenAI (como vLLM) sob o mesmo contrato `LlmProvider`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServingBackendConfig {
    Azure {
        endpoint: String,
        deployment: String,
        embedding_deployment: String,
        api_version: String,
        api_key: String,
    },
    Ollama {
        base_url: String,
        model: String,
        model_digest: String,
        timeout_seconds: u64,
        context_tokens: u32,
        max_output_tokens: u32,
    },
    VllmOpenAiCompatible {
        base_url: String,
        api_key: String,
        model_id: String,
        model_family: String,
        snapshot_id: String,
        timeout_seconds: u64,
        max_context_tokens: u32,
        max_output_tokens: u32,
    },
}

impl ServingBackendConfig {
    /// Carrega a configuração do backend LLM a partir das variáveis de ambiente do processo.
    pub fn from_env() -> Result<Self, String> {
        Self::from_env_with(|key| std::env::var(key).ok())
    }

    /// Carrega a configuração do backend LLM usando uma função de leitura de ambiente
    /// injetável (determinística para testes sem mutação global de ambiente).
    pub fn from_env_with<F>(get_var: F) -> Result<Self, String>
    where
        F: Fn(&str) -> Option<String>,
    {
        let non_empty = |key: &str| {
            get_var(key)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let required = |key: &str| non_empty(key).ok_or_else(|| format!("{key} ausente ou vazia"));

        let explicit = non_empty("ARKHE_LLM_BACKEND").map(|v| v.to_ascii_lowercase());
        let selected = match explicit.as_deref() {
            Some("ollama") => "ollama",
            Some("vllm" | "openai-compatible" | "vllm-openai-compatible") => "vllm",
            Some("azure" | "azure-openai") => "azure",
            Some(other) => {
                return Err(format!(
                    "ARKHE_LLM_BACKEND inválido: {other} (esperado: azure, ollama ou vllm)"
                ))
            }
            None => {
                if non_empty("ARKHE_OLLAMA_MODEL").is_some()
                    || non_empty("ARKHE_OLLAMA_BASE_URL").is_some()
                {
                    "ollama"
                } else if non_empty("ARKHE_VLLM_BASE_URL").is_some()
                    || non_empty("ARKHE_VLLM_MODEL").is_some()
                {
                    "vllm"
                } else if non_empty("AZURE_OPENAI_ENDPOINT").is_some() {
                    "azure"
                } else {
                    return Err(
                        "nenhum backend LLM configurado (defina ARKHE_OLLAMA_*, ARKHE_VLLM_* ou AZURE_OPENAI_*)"
                            .into(),
                    );
                }
            }
        };

        match selected {
            "ollama" => {
                let base_url = non_empty("ARKHE_OLLAMA_BASE_URL")
                    .unwrap_or_else(|| "http://127.0.0.1:11434".into());
                let model = required("ARKHE_OLLAMA_MODEL")?;
                let model_digest = required("ARKHE_OLLAMA_MODEL_DIGEST")?;
                let timeout_seconds =
                    parse_env_u64(&non_empty, "ARKHE_OLLAMA_TIMEOUT_SECONDS", 30)?;
                let context_tokens =
                    parse_env_u32(&non_empty, "ARKHE_OLLAMA_CONTEXT_TOKENS", 4096)?;
                let max_output_tokens =
                    parse_env_u32(&non_empty, "ARKHE_OLLAMA_MAX_OUTPUT_TOKENS", 512)?;
                Ok(Self::Ollama {
                    base_url,
                    model,
                    model_digest,
                    timeout_seconds,
                    context_tokens,
                    max_output_tokens,
                })
            }
            "vllm" => {
                let base_url = required("ARKHE_VLLM_BASE_URL")?;
                let api_key = non_empty("ARKHE_VLLM_API_KEY")
                    .or_else(|| non_empty("OPENAI_API_KEY"))
                    .ok_or_else(|| {
                        "ARKHE_VLLM_API_KEY (ou OPENAI_API_KEY) ausente ou vazia".to_string()
                    })?;
                let model_id = required("ARKHE_VLLM_MODEL")?;
                let model_family = non_empty("ARKHE_VLLM_MODEL_FAMILY")
                    .unwrap_or_else(|| "vllm-openai-compatible".into());
                let snapshot_id =
                    non_empty("ARKHE_VLLM_SNAPSHOT_ID").unwrap_or_else(|| model_id.clone());
                let timeout_seconds = parse_env_u64(&non_empty, "ARKHE_VLLM_TIMEOUT_SECONDS", 30)?;
                let max_context_tokens =
                    parse_env_u32(&non_empty, "ARKHE_VLLM_CONTEXT_TOKENS", 8192)?;
                let max_output_tokens =
                    parse_env_u32(&non_empty, "ARKHE_VLLM_MAX_OUTPUT_TOKENS", 512)?;
                Ok(Self::VllmOpenAiCompatible {
                    base_url,
                    api_key,
                    model_id,
                    model_family,
                    snapshot_id,
                    timeout_seconds,
                    max_context_tokens,
                    max_output_tokens,
                })
            }
            _ => {
                let endpoint = required("AZURE_OPENAI_ENDPOINT")?;
                let deployment = required("AZURE_OPENAI_DEPLOYMENT")?;
                let api_key = required("AZURE_OPENAI_API_KEY")?;
                let api_version =
                    non_empty("AZURE_OPENAI_API_VERSION").unwrap_or_else(|| "2024-10-21".into());
                let embedding_deployment = required("AZURE_OPENAI_EMBEDDING_DEPLOYMENT")?;
                Ok(Self::Azure {
                    endpoint,
                    deployment,
                    embedding_deployment,
                    api_version,
                    api_key,
                })
            }
        }
    }
}

fn parse_env_u64<F>(non_empty: &F, key: &str, default: u64) -> Result<u64, String>
where
    F: Fn(&str) -> Option<String>,
{
    match non_empty(key) {
        Some(raw) => raw
            .parse::<u64>()
            .map_err(|_| format!("{key} deve ser um inteiro positivo válido: {raw}")),
        None => Ok(default),
    }
}

fn parse_env_u32<F>(non_empty: &F, key: &str, default: u32) -> Result<u32, String>
where
    F: Fn(&str) -> Option<String>,
{
    match non_empty(key) {
        Some(raw) => raw
            .parse::<u32>()
            .map_err(|_| format!("{key} deve ser um inteiro positivo válido: {raw}")),
        None => Ok(default),
    }
}

/// Limite padrão de fluxos SSE concorrentes em `POST /v1/ask/stream`.
pub const DEFAULT_MAX_CONCURRENT_STREAMS: usize = 16;

/// Tempo máximo padrão de espera por um slot na fila bounded de `POST /v1/ask/stream`.
pub const DEFAULT_STREAM_QUEUE_TIMEOUT_MS: u64 = 5_000;

/// Configuração da fila bounded (`tokio::sync::Semaphore`) do endpoint `POST /v1/ask/stream`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamQueueConfig {
    pub max_concurrent_streams: usize,
    pub acquire_timeout: std::time::Duration,
}

impl Default for StreamQueueConfig {
    fn default() -> Self {
        Self {
            max_concurrent_streams: DEFAULT_MAX_CONCURRENT_STREAMS,
            acquire_timeout: std::time::Duration::from_millis(DEFAULT_STREAM_QUEUE_TIMEOUT_MS),
        }
    }
}

impl StreamQueueConfig {
    /// Cria uma configuração de fila bounded garantindo ao menos 1 slot de concorrência.
    pub fn new(max_concurrent_streams: usize, acquire_timeout: std::time::Duration) -> Self {
        Self {
            max_concurrent_streams: max_concurrent_streams.max(1),
            acquire_timeout,
        }
    }

    /// Carrega a configuração de fila bounded a partir do ambiente.
    pub fn from_env() -> Self {
        let max_concurrent_streams = std::env::var("ARKHE_ASK_MAX_CONCURRENT_STREAMS")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(DEFAULT_MAX_CONCURRENT_STREAMS);
        let timeout_ms = std::env::var("ARKHE_ASK_STREAM_QUEUE_TIMEOUT_MS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_STREAM_QUEUE_TIMEOUT_MS);
        Self::new(
            max_concurrent_streams,
            std::time::Duration::from_millis(timeout_ms),
        )
    }
}

pub struct AskPipeline<S, L> {
    store: S,
    llm: L,
    verifier: OverlapVerifier,
    snapshot_trust: Option<crate::providers::invariant::SnapshotCheckpointTrust>,
}

impl<S: ChunkStore, L: LlmProvider> AskPipeline<S, L> {
    pub fn new(store: S, llm: L) -> Self {
        Self {
            store,
            llm,
            verifier: OverlapVerifier::default(),
            snapshot_trust: None,
        }
    }

    /// Require every retrieved `ChunkEvidence` MMR root to be authenticated by a
    /// valid [`crate::providers::invariant::SignedSnapshotCheckpoint`] under `trust`.
    pub fn with_snapshot_trust(
        mut self,
        trust: crate::providers::invariant::SnapshotCheckpointTrust,
    ) -> Self {
        self.snapshot_trust = Some(trust);
        self
    }

    async fn retrieve_and_validate(
        &self,
        tenant: &str,
        query: &str,
    ) -> Result<RetrievalBatch, AskError> {
        if tenant.trim().is_empty() {
            return Err(AskError::Unauthorized);
        }
        if query.trim().is_empty() {
            return Err(AskError::EmptyQuery);
        }
        let retrieved = self
            .store
            .retrieve_evidenced(tenant, query, 4)
            .instrument(tracing::info_span!("arkhe.ask.rag.retrieve"))
            .await
            .map_err(AskError::Store)?;
        let chunks = &retrieved.chunks;
        if !retrieved.evidence.is_empty() {
            if retrieved.evidence.len() != chunks.len() {
                return Err(AskError::Store(
                    "invalid retrieval inclusion evidence".into(),
                ));
            }
            for (e, c) in retrieved.evidence.iter().zip(chunks) {
                if e.id != c.id || e.text != c.text {
                    return Err(AskError::Store(
                        "invalid retrieval inclusion evidence".into(),
                    ));
                }
                if let Some(ref trust) = self.snapshot_trust {
                    e.verify_with_checkpoint(tenant, trust)
                        .map_err(AskError::Store)?;
                } else if !e.verify(tenant, &e.inclusion_proof.root) {
                    return Err(AskError::Store(
                        "invalid retrieval inclusion evidence".into(),
                    ));
                }
            }
        }
        if chunks.iter().any(|chunk| chunk.tenant_id != tenant) {
            return Err(AskError::Store(
                "store returned evidence outside tenant scope".into(),
            ));
        }
        if chunks.is_empty() {
            return Err(AskError::Store("no evidence retrieved".into()));
        }
        Ok(retrieved)
    }

    fn verify_and_seal(
        &self,
        tenant: &str,
        retrieved: RetrievalBatch,
        generated: GeneratedAnswer,
    ) -> Result<AskResponse, AskError> {
        let chunks = retrieved.chunks;

        // The layer that makes this more than a RAG tutorial.
        let evidence: Vec<Evidence<'_>> = chunks
            .iter()
            .map(|c| Evidence {
                id: c.id.as_str(),
                text: c.text.as_str(),
            })
            .collect();
        let claims: Vec<Claim<'_>> = generated
            .claims
            .iter()
            .map(|c| Claim {
                text: c.text.as_str(),
                evidence_id: c.evidence_id.as_str(),
            })
            .collect();
        tracing::info_span!("arkhe.ask.rag.verify")
            .in_scope(|| self.verifier.verify(&claims, &evidence))
            .map_err(AskError::UnsupportedClaim)?;

        // Proof digest: cited evidence ids then claims, length-prefixed,
        // under the ask domain.
        let mut evidence_ids: Vec<String> = Vec::new();
        let mut buf = Vec::new();
        buf.extend_from_slice(&(tenant.len() as u64).to_be_bytes());
        buf.extend_from_slice(tenant.as_bytes());
        for claim in &generated.claims {
            if !evidence_ids.contains(&claim.evidence_id) {
                evidence_ids.push(claim.evidence_id.clone());
            }
        }
        for id in &evidence_ids {
            buf.extend_from_slice(&(id.len() as u64).to_be_bytes());
            buf.extend_from_slice(id.as_bytes());
        }
        for claim in &generated.claims {
            buf.extend_from_slice(&(claim.text.len() as u64).to_be_bytes());
            buf.extend_from_slice(claim.text.as_bytes());
            buf.extend_from_slice(&(claim.evidence_id.len() as u64).to_be_bytes());
            buf.extend_from_slice(claim.evidence_id.as_bytes());
        }
        let chunk_evidence: Vec<_> = retrieved
            .evidence
            .into_iter()
            .filter(|e| evidence_ids.contains(&e.id))
            .collect();
        let record_digest = if chunk_evidence.is_empty() {
            Digest32::blake3(b"AKG:ASK:PROOF:v2\0", &buf)
        } else {
            // The opt-in v3 commitment also binds the cited content and snapshot
            // proofs. Legacy providers preserve their v2 bytes and domain.
            let encoded = arkhe_core::canonical::encode_value(
                &serde_json::to_value(&chunk_evidence)
                    .map_err(|e| AskError::Store(format!("evidence encoding: {e}")))?,
            );
            buf.extend_from_slice(&(encoded.len() as u64).to_be_bytes());
            buf.extend_from_slice(&encoded);
            Digest32::blake3(b"AKG:ASK:PROOF:v3\0", &buf)
        };
        Ok(AskResponse {
            answer: generated.answer,
            claims: generated.claims,
            chunk_evidence,
            citation_proof: CitationProof {
                tenant_id: tenant.to_string(),
                evidence_ids,
                record_digest,
            },
            custody_receipt: None,
            custody_proof: None,
            custody_receipt_id: None,
        })
    }

    pub async fn ask(&self, tenant: &str, query: &str) -> Result<AskResponse, AskError> {
        let retrieved = self.retrieve_and_validate(tenant, query).await?;
        let generated = self
            .llm
            .answer(query, &retrieved.chunks)
            .instrument(tracing::info_span!("arkhe.ask.rag.generate"))
            .await
            .map_err(AskError::Llm)?;
        self.verify_and_seal(tenant, retrieved, generated)
    }

    /// Executa o pipeline `/v1/ask/stream` emitindo chunks incrementais via `delta_tx`
    /// e preservando a verificação *fail-closed* no `CitationVerifier` antes de retornar
    /// [`AskResponse`] (ou [`AskError::UnsupportedClaim`]).
    pub async fn ask_stream(
        &self,
        tenant: &str,
        query: &str,
        delta_tx: tokio::sync::mpsc::Sender<String>,
    ) -> Result<AskResponse, AskError> {
        let retrieved = self.retrieve_and_validate(tenant, query).await?;
        let generated = self
            .llm
            .stream_answer(query, &retrieved.chunks, delta_tx)
            .instrument(tracing::info_span!("arkhe.ask.rag.generate"))
            .await
            .map_err(AskError::Llm)?;
        self.verify_and_seal(tenant, retrieved, generated)
    }
}
